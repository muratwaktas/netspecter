"""
NetSpecter Core Configuration.
Provides centralized settings, common port dictionaries, standard HTTP user agents,
and scan concurrency controls.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class Settings(BaseModel):
    """Application runtime settings and limits."""

    # Concurrency and performance
    max_concurrent_hosts: int = Field(default=50, ge=1, le=500)
    max_concurrent_ports: int = Field(default=200, ge=1, le=2000)
    connect_timeout: float = Field(default=1.5, ge=0.1, le=10.0)
    banner_timeout: float = Field(default=2.0, ge=0.2, le=10.0)
    http_timeout: float = Field(default=8.0, ge=1.0, le=30.0)

    # HTTP client identity
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 NetSpecter/0.1.0"
    )

    # Common port presets
    top_20_ports: list[int] = Field(
        default_factory=lambda: [
            21,
            22,
            23,
            25,
            53,
            80,
            110,
            135,
            139,
            143,
            443,
            445,
            993,
            995,
            1433,
            1521,
            3306,
            3389,
            5432,
            8080,
        ]
    )

    top_100_ports: list[int] = Field(
        default_factory=lambda: [
            20,
            21,
            22,
            23,
            25,
            53,
            67,
            68,
            69,
            80,
            88,
            110,
            123,
            135,
            137,
            138,
            139,
            143,
            161,
            162,
            179,
            389,
            443,
            445,
            465,
            500,
            514,
            515,
            520,
            587,
            631,
            636,
            873,
            902,
            989,
            990,
            993,
            995,
            1025,
            1080,
            1194,
            1433,
            1434,
            1521,
            1723,
            1812,
            1813,
            2049,
            2082,
            2083,
            2181,
            2222,
            2375,
            2376,
            3000,
            3128,
            3306,
            3389,
            4369,
            5000,
            5060,
            5432,
            5672,
            5900,
            5985,
            5986,
            6379,
            6667,
            7000,
            8000,
            8008,
            8080,
            8081,
            8443,
            8500,
            8888,
            9000,
            9042,
            9090,
            9092,
            9100,
            9200,
            9300,
            9418,
            9999,
            11211,
            27017,
            27018,
            28017,
            50000,
            50070,
        ]
    )


# Global settings singleton
settings = Settings()
