# NetSpecter ⚡

**[🇹🇷 Türkçe Dokümantasyon](README.tr.md) | [🇬🇧 English](README.md)**

[![License: MIT](https://img.shields.io/badge/Lisans-MIT-blue.svg)](LICENSE)
[![Python Sürümü](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Kod Stili: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Testler: Pytest](https://img.shields.io/badge/tests-pytest-green.svg)](https://docs.pytest.org/)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%20Uyumlu-orange.svg)](https://owasp.org/www-project-top-ten/)
[![SARIF v2.1.0](https://img.shields.io/badge/SARIF-GitHub%20Security%20Haz%C4%B1r-purple.svg)](https://sarifweb.azurewebsites.net/)

> **Yeni Nesil Ağ Keşfi, Yüksek Hızlı Port Denetimi, OWASP Web/API Güvenliği ve Gerçek Zamanlı SOC Operasyon Platformu.**

**NetSpecter**, Python 3.12+ ve `asyncio` eşzamanlılık çekirdeği ile geliştirilmiş modüler bir siber güvenlik denetim ve saldırı yüzeyi analiz platformudur. Sistem yöneticilerinin, siber güvenlik uzmanlarının ve DevSecOps ekiplerinin ağ varlıklarını keşfetmesini, açık servisleri ve CVE zafiyetlerini belirlemesini, zarar vermeyen (non-destructive) OWASP web/API/bulut denetimleri yürütmesini ve **tamamen Türkçe veya İngilizce** etkileşimli raporlar ile otonom yama betikleri üretmesini sağlar.

---

## 🌟 Öne Çıkan Yetenekler

- **🇹🇷 Tam Türkçe & İngilizce Dil Desteği (`i18n`)**: PowerShell/terminal tabloları, canlı tarama aşamaları, zafiyet başlıkları, çözüm önerileri ve üretilen HTML / Yönetici raporları tek komutla (`netspecter dil tr`) kalıcı Türkçe çalışır.
- **🖥️ Gerçek Zamanlı Web SOC Kontrol Paneli (`dashboard`)**: FastAPI ve WebSocket destekli modern karanlık tema SOC arayüzü; canlı tarama akışı, saldırı yüzeyi topoloji grafiği, MITRE ATT&CK matrisi ve tek tıkla rapor dışa aktarımı sunar.
- **📡 Ağ, Port, DNS ve Çevre İstihbaratı (`discover`, `scan`, `dns`, `waf`, `intel`)**:
  - ICMP/TCP ping taraması, Layer-2 ARP & MAC üretici (OUI) tespiti, servis banner yakalama ve CPE / CISA KEV / EPSS CVE eşleştirmesi.
  - DNS kayıt analizi, SPF/DMARC e-posta güvenliği, AXFR bölge aktarımı kontrolü, ASN/BGP ağ profili, alt alan adı ele geçirme (Subdomain Takeover) ve marka taklidi (Typosquatting) tespiti.
  - Cloudflare, AWS WAF, Akamai, Imperva, Fastly, ModSecurity güvenlik duvarı parmak izi analizi.
- **🌐 Kapsamlı OWASP Web, API ve Şablon Denetimi (`crawl`, `audit`, `fuzz`, `template`, `api`, `secret`)**:
  - Asenkron form/uç nokta haritalama, güvenlik başlıkları (HSTS, CSP, X-Frame-Options), çerez ve CORS denetimi.
  - SQLi, NoSQLi, XSS, İşletim Sistemi Komut Enjeksiyonu (CMDi), Dizin Geçişi (LFI), SSRF, Açık Yönlendirme, HTTP Request Smuggling, Cache Poisoning, WebSocket, IDOR ve Race Condition kontrolleri.
  - Nuclei uyumlu YAML şablon motoru, OpenAPI/Swagger & GraphQL sözleşme denetçisi ve Shannon entropi + IIN/BIN doğrulamalı gizli anahtar (AWS, GitHub, Stripe, JWT, Private Key) avcısı.
- **⚡ Katman-7 (Layer 7) Web Trafik & Dayanıklılık Testleri (`traffic`)**: HTTP/1.1 & HTTP/2 TTFB gecikme şelalesi, eşzamanlı bağlantı kapasitesi ve Rate-Limit (`429`) analizi.
- **☁️ Bulut, Konteyner, Tedarik Zinciri, IoT/ICS ve Yapay Zeka (`cloud`, `k8s`, `supplychain`, `crypto`, `iot`, `ai`)**:
  - Açık S3/GCS/Azure depolama alanı taraması, Docker/Kubelet kontrolü, K8s RBAC analizi, GitHub Actions CI/CD tedarik zinciri denetimi.
  - SSL Labs tarzı (`A+` – `F`) TLS 1.0–1.3 protokol, şifre takımı (PFS/AEAD/SWEET32) ve X.509 sertifika denetimi.
  - Endüstriyel SCADA/IoT protokolleri (Modbus TCP, MQTT, BACnet, CoAP, Siemens S7comm) ve OWASP LLM Top 10 (Prompt Injection, Jailbreak, Paket Halüsinasyonu) testleri.
- **🛠️ Otonom Yama Sentezi ve Yönetici Raporlaması (`remediate`, `report`)**:
  - Tespit edilen bulgular için hazır Bash sıkılaştırma betikleri, sunucu konfigürasyonları ve `site_remediation.yml` Ansible Playbook üretimi.
  - Filtrelenebilir Teknik HTML Raporu, CVSS v3.1 radar grafikli C-Level Yönetici Pentest Raporu, GitHub SARIF v2.1.0 ve JSON çıktıları.

---

## 🚀 Kurulum

### Seçenek 1: `uv` ile Hızlı Kurulum (Önerilen)

```bash
git clone https://github.com/muratwaktas/netspecter.git
cd netspecter

# Sanal ortamı ve bağımlılıkları kur
uv sync

# Çalıştır
uv run netspecter --help
```

### Seçenek 2: Standart Python `venv` Kurulumu

```powershell
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -e .
netspecter --help
```

### Seçenek 3: Docker ile Çalıştırma

```bash
docker build -t netspecter:latest .
docker run --rm netspecter:latest full example.com --tr
```

---

## 💻 Hızlı Kullanım Kılavuzu

### 1. Dil Seçimi (Kalıcı Türkçe veya İngilizce)
```powershell
netspecter dil tr     # Tüm terminal çıktıları ve raporları kalıcı Türkçe yapar
netspecter lang en    # İngilizceye çevirir
```

### 2. Uçtan Uca Tam Güvenlik Denetimi (`full`)
Tek komutla DNS, WAF, Port Tarama, Crawler, OWASP Web/API Denetimi, YAML Şablonları, Fuzzer, Gizli Anahtar Taraması, Bulut, TLS/SSL, Otonom Yama ve HTML/Yönetici raporlarını üretir:

```powershell
# Tam kapsamlı Türkçe güvenlik taraması
netspecter full example.com --tr

# Özel başlık/çerez ile kimlik doğrulamalı tarama ve SARIF çıktısı
netspecter full example.com -p top100 `
  -H "Authorization: Bearer <TOKEN>" `
  --html teknik_rapor.html `
  --executive yonetici_raporu.html `
  --sarif github_security.sarif
```

### 3. Gerçek Zamanlı Web SOC Kontrol Paneli (`dashboard`)
```powershell
# Yerel SOC Dashboard'u başlat ve tarayıcıda aç (http://127.0.0.1:8443)
netspecter dashboard --host 127.0.0.1 --port 8443 --open-browser

# Uzak sunucuda (ör. Azure/AWS VM) API anahtarı korumasıyla çalıştırma
$env:NETSPECTER_API_TOKEN="guclu-gizli-anahtar"
netspecter dashboard --host 0.0.0.0 --port 8443
```

### 4. Sık Kullanılan Modüler Komutlar
```powershell
# Ağ keşfi ve hızlı port tarama
netspecter discover 192.168.1.0/24
netspecter scan example.com --ports top100

# DNS/E-posta güvenliği ve WAF tespiti
netspecter dns example.com
netspecter waf https://example.com --active

# OWASP Web denetimi ve Layer-7 trafik/performans testi
netspecter audit https://example.com --html web_denetim.html
netspecter traffic run https://example.com

# TLS/SSL kriptografik analiz ve gizli anahtar taraması
netspecter tls audit example.com
netspecter secret scan https://example.com --crawl

# Otonom yama (Ansible + Bash) ve saldırı yolu simülasyonu
netspecter remediate --cve CVE-2024-6387 --target 192.168.1.100 --out ./yamalar
netspecter simulate corp.internal --patch CVE-2024-6387
```

---

## 🧪 Test ve Kod Kalitesi Doğrulama

```bash
# Birim ve entegrasyon testlerini çalıştır (820+ test)
uv run pytest -v

# Statik tip kontrolü (Mypy)
uv run mypy src/netspecter

# Ruff kod kalitesi ve format kontrolü
uv run ruff check src tests
uv run ruff format --check src tests
```

---

## ⚖️ Yasal Uyarı ve Etik Kullanım

> [!IMPORTANT]
> **NetSpecter yalnızca yetkili güvenlik denetimleri, onaylanmış kapsamdaki sızma testleri ve eğitim/araştırma faaliyetleri için geliştirilmiştir.**
>
> Sistem sahibinden önceden yazılı izin alınmaksızın herhangi bir ağa, sunucuya veya web uygulamasına güvenlik taraması yapmak yasa dışıdır. Geliştiriciler aracın yetkisiz veya kötüye kullanımından doğabilecek hiçbir hukuki veya teknik sorumluluğu kabul etmez.

---

## 📄 Lisans

Bu proje [MIT Lisansı](LICENSE) kapsamında lisanslanmıştır.
