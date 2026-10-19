"""
NetSpecter Active Directory Binary Security Descriptor & DACL Parser.
Implements low-level binary unpacking of Windows NT Security Descriptors (MS-DTYP 2.4.6),
Discretionary Access Control Lists (DACLs), Access Control Entries (ACEs),
and SID binary structures. Maps Windows Access Masks to offensive security abuse primitives.
"""

from __future__ import annotations

import logging
import struct
import uuid

from netspecter.audit.network.ad.models import (
    ADACE,
    EXTENDED_RIGHT_DCSYNC_GET_CHANGES,
    EXTENDED_RIGHT_DCSYNC_GET_CHANGES_ALL,
    EXTENDED_RIGHT_SELF_ADD_MEMBER,
    EXTENDED_RIGHT_USER_FORCE_CHANGE_PASSWORD,
    AceType,
    ADEdge,
    ADEdgeType,
    ADSecurityDescriptor,
    DSAccessRights,
    StandardAccessRights,
)

logger = logging.getLogger("netspecter.audit.network.ad.dacl")

# MS-DTYP 2.4.4.1 ACE Flags
OBJECT_TYPE_PRESENT = 0x00000001
INHERITED_OBJECT_TYPE_PRESENT = 0x00000002


class SidParser:
    """Unpacks binary Windows Security Identifier (SID) structures (MS-DTYP 2.4.4)."""

    @staticmethod
    def parse_binary_sid(data: bytes, offset: int = 0) -> tuple[str, int]:
        """
        Parses a binary SID from data buffer.
        Returns: (Formatted SID string like 'S-1-5-21-...', bytes_consumed)
        """
        if len(data) < offset + 8:
            raise ValueError(f"Buffer too short for SID at offset {offset}")

        revision = data[offset]
        sub_auth_count = data[offset + 1]

        # IdentifierAuthority is 6 bytes big-endian
        id_auth_bytes = data[offset + 2 : offset + 8]
        # Usually authority fits in integer
        id_auth = int.from_bytes(id_auth_bytes, byteorder="big")

        cur_offset = offset + 8
        sub_authorities: list[int] = []

        for _ in range(sub_auth_count):
            if len(data) < cur_offset + 4:
                raise ValueError("Buffer truncated while reading sub-authorities")
            sub_auth = struct.unpack("<I", data[cur_offset : cur_offset + 4])[0]
            sub_authorities.append(sub_auth)
            cur_offset += 4

        sid_str = f"S-{revision}-{id_auth}"
        if sub_authorities:
            sid_str += "-" + "-".join(str(sa) for sa in sub_authorities)

        bytes_consumed = cur_offset - offset
        return sid_str, bytes_consumed


class DaclParser:
    """
    Parses raw binary `nTSecurityDescriptor` attribute and extracts ACEs.
    Identifies privilege escalation opportunities and converts them to graph edges.
    """

    @classmethod
    def parse_security_descriptor(cls, data: bytes) -> ADSecurityDescriptor:
        """
        Decodes a binary nTSecurityDescriptor (MS-DTYP 2.4.6).
        Returns populated ADSecurityDescriptor model.
        """
        if len(data) < 20:
            raise ValueError("Buffer too small for Windows Security Descriptor header")

        revision, sbz1, control, owner_offset, group_offset, sacl_offset, dacl_offset = (
            struct.unpack("<BBHIIII", data[:20])
        )

        owner_sid: str | None = None
        group_sid: str | None = None
        aces: list[ADACE] = []

        if owner_offset != 0 and owner_offset < len(data):
            try:
                owner_sid, _ = SidParser.parse_binary_sid(data, owner_offset)
            except Exception as e:
                logger.debug("Failed to parse Owner SID: %s", e)

        if group_offset != 0 and group_offset < len(data):
            try:
                group_sid, _ = SidParser.parse_binary_sid(data, group_offset)
            except Exception as e:
                logger.debug("Failed to parse Group SID: %s", e)

        # Parse DACL if present
        dacl_present = bool(control & 0x0004) and dacl_offset != 0
        if dacl_present and dacl_offset < len(data):
            aces = cls.parse_dacl(data, dacl_offset)

        return ADSecurityDescriptor(
            owner_sid=owner_sid,
            group_sid=group_sid,
            dacl_present=dacl_present,
            dacl_count=len(aces),
            aces=aces,
        )

    @classmethod
    def parse_dacl(cls, data: bytes, offset: int) -> list[ADACE]:
        """Unpacks DACL header and iterates through ACE entries (MS-DTYP 2.4.5)."""
        if len(data) < offset + 8:
            return []

        acl_revision, sbz1, acl_size, ace_count, sbz2 = struct.unpack(
            "<BBHHH", data[offset : offset + 8]
        )

        cur_offset = offset + 8
        aces: list[ADACE] = []

        for _ in range(ace_count):
            if len(data) < cur_offset + 4:
                break

            ace_type_byte, ace_flags, ace_size = struct.unpack(
                "<BBH", data[cur_offset : cur_offset + 4]
            )
            if ace_size == 0 or cur_offset + ace_size > len(data):
                break

            ace_data = data[cur_offset : cur_offset + ace_size]
            cur_offset += ace_size

            try:
                ace = cls._parse_single_ace(ace_data, ace_type_byte, ace_flags)
                if ace:
                    aces.append(ace)
            except Exception as e:
                logger.debug("Error parsing single ACE: %s", e)

        return aces

    @classmethod
    def _parse_single_ace(cls, ace_data: bytes, ace_type_byte: int, ace_flags: int) -> ADACE | None:
        """Parses a single ACCESS_ALLOWED_ACE or ACCESS_ALLOWED_OBJECT_ACE."""
        if len(ace_data) < 8:
            return None

        mask = struct.unpack("<I", ace_data[4:8])[0]
        inherited = bool(ace_flags & 0x10)  # INHERITED_ACE

        object_type_guid: str | None = None
        inherited_object_type_guid: str | None = None
        sid_offset = 8

        # ACCESS_ALLOWED_OBJECT_ACE (0x05) or ACCESS_DENIED_OBJECT_ACE (0x06)
        if ace_type_byte in (
            AceType.ACCESS_ALLOWED_OBJECT.value,
            AceType.ACCESS_DENIED_OBJECT.value,
        ):
            if len(ace_data) < 12:
                return None
            flags = struct.unpack("<I", ace_data[8:12])[0]
            sid_offset = 12

            if flags & OBJECT_TYPE_PRESENT:
                if len(ace_data) >= sid_offset + 16:
                    raw_guid = ace_data[sid_offset : sid_offset + 16]
                    object_type_guid = cls._unpack_guid(raw_guid)
                    sid_offset += 16

            if flags & INHERITED_OBJECT_TYPE_PRESENT:
                if len(ace_data) >= sid_offset + 16:
                    raw_guid = ace_data[sid_offset : sid_offset + 16]
                    inherited_object_type_guid = cls._unpack_guid(raw_guid)
                    sid_offset += 16

        if len(ace_data) < sid_offset + 8:
            return None

        principal_sid, _ = SidParser.parse_binary_sid(ace_data, sid_offset)

        # Resolve human-readable rights
        resolved_rights = cls._resolve_rights(mask, object_type_guid)

        try:
            ace_type_enum = AceType(ace_type_byte)
        except ValueError:
            ace_type_enum = AceType.ACCESS_ALLOWED

        return ADACE(
            ace_type=ace_type_enum,
            principal_sid=principal_sid,
            mask=mask,
            inherited=inherited,
            object_type_guid=object_type_guid,
            inherited_object_type_guid=inherited_object_type_guid,
            resolved_rights=resolved_rights,
        )

    @staticmethod
    def _unpack_guid(guid_bytes: bytes) -> str:
        """Unpacks Microsoft little-endian binary GUID representation to RFC string."""
        if len(guid_bytes) != 16:
            return str(uuid.UUID(bytes=guid_bytes))
        d1, d2, d3 = struct.unpack("<IHH", guid_bytes[:8])
        d4 = guid_bytes[8:]
        return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[:2].hex()}-{d4[2:].hex()}"

    @classmethod
    def _resolve_rights(cls, mask: int, object_guid: str | None) -> list[str]:
        """Resolves access rights bitmask and GUIDs into human-readable right names."""
        rights: list[str] = []

        if mask & StandardAccessRights.GENERIC_ALL.value or mask == 0x000F01FF:
            rights.append("GenericAll")
        if mask & StandardAccessRights.GENERIC_WRITE.value:
            rights.append("GenericWrite")
        if mask & StandardAccessRights.WRITE_DAC.value:
            rights.append("WriteDacl")
        if mask & StandardAccessRights.WRITE_OWNER.value:
            rights.append("WriteOwner")

        # Active Directory specific rights
        if mask & DSAccessRights.DS_CONTROL_ACCESS.value:
            if object_guid:
                guid_lower = object_guid.lower()
                if guid_lower == EXTENDED_RIGHT_DCSYNC_GET_CHANGES:
                    rights.append("DS-Replication-Get-Changes")
                elif guid_lower == EXTENDED_RIGHT_DCSYNC_GET_CHANGES_ALL:
                    rights.append("DS-Replication-Get-Changes-All")
                elif guid_lower == EXTENDED_RIGHT_USER_FORCE_CHANGE_PASSWORD:
                    rights.append("User-Force-Change-Password")
                elif guid_lower == EXTENDED_RIGHT_SELF_ADD_MEMBER:
                    rights.append("Self-Add-Member")
                else:
                    rights.append(f"ExtendedRight({object_guid})")
            else:
                rights.append("AllExtendedRights")

        if mask & DSAccessRights.DS_SELF.value:
            rights.append("Self_AddMember")

        if mask & DSAccessRights.DS_WRITE_PROP.value:
            rights.append("WriteProperty")

        return rights

    @classmethod
    def extract_abuse_edges(
        cls,
        target_sid: str,
        security_descriptor: ADSecurityDescriptor,
        target_type: str = "User",
    ) -> list[ADEdge]:
        """
        Translates parsed Security Descriptor into actionable offensive graph edges.
        Discovers GenericAll, WriteDacl, WriteOwner, ForceChangePassword, DCSync, etc.
        """
        edges: list[ADEdge] = []

        # 1. Owner privilege
        if security_descriptor.owner_sid and security_descriptor.owner_sid != target_sid:
            edges.append(
                ADEdge(
                    source_sid=security_descriptor.owner_sid,
                    target_sid=target_sid,
                    edge_type=ADEdgeType.OWNER,
                    label="Owner",
                    weight=1.0,
                    exploit_primitive="Owner can modify target DACL to grant themselves GenericAll.",
                    remediation_advice=f"Reset object owner of {target_sid} to Domain Admins.",
                )
            )

        # Track extended rights for DCSync pair
        dc_sync_rights: dict[str, set[str]] = {}

        for ace in security_descriptor.aces:
            if ace.ace_type not in (AceType.ACCESS_ALLOWED, AceType.ACCESS_ALLOWED_OBJECT):
                continue
            if ace.principal_sid == target_sid:
                continue

            src_sid = ace.principal_sid
            mask = ace.mask
            guid = (ace.object_type_guid or "").lower()

            # GenericAll
            if (
                mask & StandardAccessRights.GENERIC_ALL.value
                or mask == 0x000F01FF
                or (mask & 0x000F0000) == 0x000F0000
            ):
                edges.append(
                    ADEdge(
                        source_sid=src_sid,
                        target_sid=target_sid,
                        edge_type=ADEdgeType.GENERIC_ALL,
                        label="GenericAll",
                        is_inherited=ace.inherited,
                        weight=1.0,
                        exploit_primitive="Full control over target object. Reset password, edit memberships, or SPN.",
                        remediation_advice=f"Remove GenericAll permission for {src_sid} on {target_sid}.",
                    )
                )
                continue

            # WriteDacl
            if mask & StandardAccessRights.WRITE_DAC.value:
                edges.append(
                    ADEdge(
                        source_sid=src_sid,
                        target_sid=target_sid,
                        edge_type=ADEdgeType.WRITE_DACL,
                        label="WriteDacl",
                        is_inherited=ace.inherited,
                        weight=1.2,
                        exploit_primitive="Can modify DACL to grant itself GenericAll over the target.",
                        remediation_advice=f"Revoke WRITE_DAC permission for {src_sid}.",
                    )
                )

            # WriteOwner
            if mask & StandardAccessRights.WRITE_OWNER.value:
                edges.append(
                    ADEdge(
                        source_sid=src_sid,
                        target_sid=target_sid,
                        edge_type=ADEdgeType.WRITE_OWNER,
                        label="WriteOwner",
                        is_inherited=ace.inherited,
                        weight=1.5,
                        exploit_primitive="Can seize ownership of the object and subsequently rewrite DACL.",
                        remediation_advice=f"Revoke WRITE_OWNER permission for {src_sid}.",
                    )
                )

            # GenericWrite
            if mask & StandardAccessRights.GENERIC_WRITE.value:
                edges.append(
                    ADEdge(
                        source_sid=src_sid,
                        target_sid=target_sid,
                        edge_type=ADEdgeType.GENERIC_WRITE,
                        label="GenericWrite",
                        is_inherited=ace.inherited,
                        weight=1.8,
                        exploit_primitive="Can modify attributes (e.g. scriptPath, servicePrincipalName, member).",
                        remediation_advice=f"Restrict GenericWrite rights for {src_sid}.",
                    )
                )

            # ForceChangePassword (Specific to User objects)
            if target_type.lower() == "user":
                if (
                    mask & DSAccessRights.DS_CONTROL_ACCESS.value
                    and guid == EXTENDED_RIGHT_USER_FORCE_CHANGE_PASSWORD
                ):
                    edges.append(
                        ADEdge(
                            source_sid=src_sid,
                            target_sid=target_sid,
                            edge_type=ADEdgeType.FORCE_CHANGE_PASSWORD,
                            label="ForceChangePassword",
                            is_inherited=ace.inherited,
                            weight=1.1,
                            exploit_primitive="Can reset target user password without knowing existing credentials.",
                            remediation_advice=f"Revoke User-Force-Change-Password right from {src_sid}.",
                        )
                    )

            # Self_AddMember (Specific to Groups)
            if target_type.lower() == "group":
                if (mask & DSAccessRights.DS_SELF.value) or (
                    guid == EXTENDED_RIGHT_SELF_ADD_MEMBER
                ):
                    edges.append(
                        ADEdge(
                            source_sid=src_sid,
                            target_sid=target_sid,
                            edge_type=ADEdgeType.SELF_ADD_MEMBER,
                            label="Self_AddMember",
                            is_inherited=ace.inherited,
                            weight=1.1,
                            exploit_primitive="Can add itself to this group without administrator intervention.",
                            remediation_advice=f"Remove Self-Add-Member right from {src_sid}.",
                        )
                    )

            # Extended rights on Domain object -> DCSync
            if target_type.lower() == "domain":
                if mask & DSAccessRights.DS_CONTROL_ACCESS.value:
                    if not guid:
                        # AllExtendedRights on domain implies DCSync
                        edges.append(
                            ADEdge(
                                source_sid=src_sid,
                                target_sid=target_sid,
                                edge_type=ADEdgeType.DCSYNC,
                                label="DCSync",
                                is_inherited=ace.inherited,
                                weight=1.0,
                                exploit_primitive="Has AllExtendedRights on Domain. Can execute DCSync password replication.",
                                remediation_advice=f"Revoke AllExtendedRights from {src_sid} on domain root.",
                            )
                        )
                    else:
                        if src_sid not in dc_sync_rights:
                            dc_sync_rights[src_sid] = set()
                        dc_sync_rights[src_sid].add(guid)

        # Check if principal collected both DCSync required rights
        for src_sid, rights_set in dc_sync_rights.items():
            has_get_changes = EXTENDED_RIGHT_DCSYNC_GET_CHANGES in rights_set
            has_get_changes_all = EXTENDED_RIGHT_DCSYNC_GET_CHANGES_ALL in rights_set
            if has_get_changes and has_get_changes_all:
                edges.append(
                    ADEdge(
                        source_sid=src_sid,
                        target_sid=target_sid,
                        edge_type=ADEdgeType.DCSYNC,
                        label="DCSync",
                        weight=1.0,
                        exploit_primitive="Possesses Get-Changes and Get-Changes-All rights. Full domain DCSync compromise achievable.",
                        remediation_advice=f"Revoke replication rights from non-DC principal {src_sid}.",
                    )
                )

        return edges
