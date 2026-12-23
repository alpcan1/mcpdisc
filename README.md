# AI Endpoint Inventory

Uç noktalardaki (endpoint) yapay zekâ araçlarını, agent ayarlarını, MCP sunucularını, skill dosyalarını ve bunlara verilmiş credential'ları envanterleyen, bulguları tek bir modelde raporlayan betikler.

- macOS ve Linux için **Python**, Windows için **PowerShell** sürümü vardır; her platform için tek dosya yeterlidir.
- İki sürüm aynı rapor şemasını (2.2), aynı bulgu kimliklerini ve aynı çıktı dosyalarını üretir.
- Harici bağımlılık yoktur; yalnızca standart kütüphane kullanılır.

## Depodaki dosyalar

| Dosya | Platform | Görevi |
|---|---|---|
| `ai_endpoint_inventory.py` | macOS, Linux | Python betiği. Tüm bölümleri çalıştırır ve raporu yazar. Tek dosyadır; MCP keşfi içine gömülüdür. |
| `ai_endpoint_inventory.ps1` | Windows | Aynı betiğin PowerShell karşılığı. O da tek dosyadır. |

İki dosya birbirine ihtiyaç duymaz. Dağıtırken macOS/Linux cihazlara yalnızca `.py`, Windows cihazlara yalnızca `.ps1` dosyasını gönderin.

> 2.2.1 öncesinde MCP keşfi ayrı bir `mcp_discovery.py` dosyasındaydı ve ana betikle aynı klasörde durması gerekiyordu. O dosya artık kullanılmıyor; depoda ya da cihazlarda duruyorsa kaldırabilirsiniz.

## Gereksinimler

| | macOS / Linux | Windows |
|---|---|---|
| Çalışma ortamı | Python 3.8 veya üstü | Windows PowerShell 5.1 veya PowerShell 7 |
| Ek paket | Gerekmez. `psutil` kuruluysa proses/port taraması için, `PyYAML` kuruluysa YAML konfigler için kullanılır. | Gerekmez |
| Yetki | Kendi profilini taramak için normal kullanıcı yeterlidir. Tüm profiller için root gerekir. | Aynı; tüm profiller için yönetici gerekir. |
| Kısıt | — | Betik FullLanguage modunda çalışır. AppLocker/WDAC ile ConstrainedLanguage zorlanan cihazlarda imzalanması gerekir (aksi hâlde çıkış kodu 4). |

## Hızlı başlangıç

### macOS / Linux

```bash
# Varsayılan: tüm bölümler, pasif tarama
python3 ai_endpoint_inventory.py

# Proje klasörleri, yerel port yoklaması ve PII taraması dahil
python3 ai_endpoint_inventory.py --scan-projects --probe --pii-scan --cef -o ./rapor

# Tüm kullanıcı profilleri (root)
sudo python3 ai_endpoint_inventory.py --all-users --scan-projects
```

### Windows

```powershell
# Varsayılan: tüm bölümler, pasif tarama
powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1

# Proje klasörleri, yerel port yoklaması ve PII taraması dahil
powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -ScanProjects -Probe -PiiScan -Cef -OutDir .\rapor

# Tüm kullanıcı profilleri (yönetici)
powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -AllUsers -ScanProjects
```

Çıktılar varsayılan olarak çalışılan klasördeki `ai_inventory_out/` altına yazılır.

## Taranan bölümler

| Bölüm | İçerik |
|---|---|
| `tools` | Kurulu AI CLI'ları, masaüstü uygulamaları, npm/pip paketleri, IDE eklentileri |
| `browser` | Tarayıcı AI eklentileri ve izinleri, native messaging host'lar |
| `agents` | Agent izin durumu: onaysız çalışma (bypass/auto-approve), sandbox, özel LLM adresi, hesap alan adı |
| `rules` | `CLAUDE.md`, `AGENTS.md`, `.cursorrules` gibi kural dosyalarında gizli unicode, şüpheli talimat, encode edilmiş içerik |
| `persistence` | Hook'lar, skill/plugin klasörleri, AI aracı çalıştıran zamanlanmış görevler |
| `skills` | Skill klasörlerindeki her dosyanın SHA-256'sı, klasör özeti, script taraması, onaylı liste karşılaştırması |
| `credentials` | Token dosyaları ve izinleri; shell profili, `.env` ve ortam değişkenlerindeki AI anahtarları (maskeli) |
| `runtimes` | Yerel LLM çalışma ortamları (Ollama, LM Studio vb.), dinleyen portlar, dışa açık servisler, model dosyaları |
| `os` | İşletim sistemi AI özellikleri (Windows Copilot/Recall, macOS Apple Intelligence) |
| `data` | Agent oturum/transkript verisinin konumu ve isteğe bağlı PII taraması (TCKN, IBAN, kart no) |
| `mcp` | MCP istemci konfigleri, sunucular, gömülü credential'lar, çalışan prosesler ve portlar, risk puanı |
| `opencode` | OpenCode derin denetimi: sürüm/zafiyet, izinler, paylaşım, sunucu maruziyeti, sağlayıcılar, plugin'ler, oturum verisi |

Yalnızca belirli bölümleri çalıştırmak için: `--sections agents,rules,skills` (PowerShell: `-Sections agents,rules,skills`).

## Seçenekler

| Python | PowerShell | Açıklama |
|---|---|---|
| `-o`, `--out-dir` | `-OutDir` | Rapor klasörü (varsayılan `./ai_inventory_out`) |
| `--sections` | `-Sections` | Virgülle ayrılmış bölüm listesi (varsayılan: hepsi) |
| `--all-users` | `-AllUsers` | Tüm kullanıcı profillerini tara (root/yönetici) |
| `--scan-projects` | `-ScanProjects` | Ev dizini altındaki proje klasörlerinde konfig, kural, skill ve `.env` dosyalarını ara |
| `--depth` | `-Depth` | Proje taraması derinliği (varsayılan 4) |
| `--probe` | `-Probe` | Yerel portları HTTP GET ile yokla (Ollama, LM Studio, MCP, OpenCode) |
| `--enumerate` | `-Enumerate` | MCP sunucularına bağlanıp tool/resource/prompt listesini al. **stdio sunucularını gerçekten çalıştırır.** |
| `--enumerate-filter` | `-EnumerateFilter` | Yalnızca adı bu regex ile eşleşen sunucuları envanterle |
| `--timeout` | `-Timeout` | MCP sunucusu yanıt süresi sınırı, saniye (varsayılan 20) |
| `--pii-scan` | `-PiiScan` | Transkriptlerde TCKN / IBAN / kart no / e-posta / telefon ara |
| `--pii-max-mb` | `-PiiMaxMb` | PII taraması toplam okuma bütçesi, MB (varsayılan 300) |
| `--no-models-scan` | `-NoModelsScan` | Model dosyası taramasını atla (büyük disklerde hızlandırır) |
| `--corp-domains` | `-CorpDomains` | Kurumsal e-posta alan adları; dışındaki agent hesapları işaretlenir |
| `--allowed-endpoints` | `-AllowedEndpoints` | Onaylı LLM gateway adresleri; bunlar bulgu üretmez |
| `--approved-tools` | `-ApprovedTools` | Onaylı AI araçları dosyası (satır başına bir ad) |
| `--approved-skills` | `-ApprovedSkills` | Onaylı skill listesi; bkz. [Skill bütünlüğü](#skill-bütünlüğü-ve-onaylı-liste) |
| `--export-skills-baseline` | `-ExportSkillsBaseline` | Bu makinedeki skill'lerden onaylı liste üret |
| `--opencode-only` | `-OpencodeOnly` | Yalnızca OpenCode denetimini çalıştır |
| `--oc-system-dir` | `-OcSystemDir` | OpenCode yönetilen konfig klasörü |
| `--oc-allowed-providers` | `-OcAllowedProviders` | OpenCode için onaylı model sağlayıcıları |
| `--cef` | `-Cef` | CEF biçiminde de yaz (ArcSight, QRadar, Splunk) |
| `--post-url` | `-PostUrl` | Raporu JSON olarak bu adrese POST et |
| `--post-token` | `-PostToken` | POST için Bearer token (ortam değişkeni: `AI_INVENTORY_TOKEN`) |
| `--no-files` | `-NoFiles` | Dosya yazma |
| `--json-stdout` | `-JsonStdout` | Tam raporu standart çıktıya JSON olarak yaz |
| `-q`, `--quiet` | `-Quiet` | İlerleme mesajlarını gizle |

## Çıktılar

Her çalıştırmada `ai_inventory_<host>_<tarih>` önekiyle şu dosyalar yazılır:

| Dosya | İçerik |
|---|---|
| `.json` | Tam rapor: bölümler, bulgular, özet ve skor |
| `_findings.csv` | Bulgu başına bir satır (`;` ayraçlı, UTF-8 BOM) |
| `_findings.ndjson` | SIEM için satır başına bir JSON |
| `_inventory.csv` | Bileşen envanteri: araçlar, eklentiler, MCP sunucuları, skill'ler ve dosya hash'leri |
| `.cef` | Yalnızca `--cef` / `-Cef` verilirse |
| `_errors.log` | Yalnızca PowerShell'de, betik içi beklenmeyen hata olursa |

Her bulguda şu alanlar bulunur: `id`, `severity`, `title`, `component`, `evidence`, `user`, `path`, `owasp_agentic`, `owasp_llm`, `mitre_atlas`, `remediation`.

Rapor ayrıca 0–100 arası bir durum skoru ve A–F notu içerir.

### Çıkış kodları

| Kod | Anlamı |
|---|---|
| 0 | Orta ve üstü bulgu yok |
| 1 | En yüksek bulgu orta |
| 2 | En yüksek bulgu yüksek |
| 3 | Kritik bulgu var |
| 4 | Yalnızca PowerShell: dil modu FullLanguage değil, betik çalışmadı |

## Skill bütünlüğü ve onaylı liste

`skills` bölümü her skill klasörü için şunları kaydeder:

- Klasördeki her dosyanın ham bayttan tam SHA-256'sı (`sha256sum` ve `Get-FileHash` ile aynı değer).
- Klasör özeti (`digest`) ve satır sonu farkından etkilenmeyen ikinci özet (`digest_normalized`). İkincisi sayesinde aynı skill'in Windows ve macOS kopyaları aynı listeyle eşleşir.
- Script ve ikili dosyalar; script'lerde indir-çalıştır, dış ağ ile credential erişimi ve gizleme kalıpları.

Onaylı listeyle karşılaştırma iki adımdır:

```bash
# 1) Referans makinede onaylı listeyi üretin
python3 ai_endpoint_inventory.py --sections skills --export-skills-baseline onayli_skills.json

# 2) Diğer cihazlarda bu listeyle karşılaştırın
python3 ai_endpoint_inventory.py --approved-skills onayli_skills.json
```

```powershell
powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -Sections skills -ExportSkillsBaseline onayli_skills.json
powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -ApprovedSkills onayli_skills.json
```

Liste düz metin de olabilir: satır başına `<64 haneli özet>  <skill adı>`, `#` ile başlayan satırlar yorumdur.

| Bulgu | Önem | Anlamı |
|---|---|---|
| `SKILL_SCRIPT_SUSPICIOUS` | high | Skill script'inde şüpheli davranış kalıbı |
| `SKILL_MODIFIED` | high | Skill adı listede var ama içeriği onaylı sürümden farklı |
| `SKILL_UNAPPROVED` | medium | Skill onaylı listede yok |
| `SKILL_CODE_PRESENT` | low | Skill klasöründe script ya da ikili dosya var |

Liste dosyası okunamazsa karşılaştırma yapılmaz ve betik uyarı yazar.

## Yalnızca MCP keşfi

MCP keşfi betiğin `mcp` bölümüdür; ayrı bir dosya gerekmez. Yalnızca bu bölümü çalıştırmak için:

```bash
python3 ai_endpoint_inventory.py --sections mcp                    # pasif: konfig + proses + port
python3 ai_endpoint_inventory.py --sections mcp --scan-projects    # proje klasörlerindeki .mcp.json vb. dahil
python3 ai_endpoint_inventory.py --sections mcp --probe            # dinleyen yerel portları MCP için yoklar
python3 ai_endpoint_inventory.py --sections mcp --enumerate        # sunuculara bağlanıp yetenekleri listeler (stdio sunucuları ÇALIŞIR)
```

```powershell
powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -Sections mcp -ScanProjects
```

MCP verisi raporda `sections.mcp` altındadır: `servers`, `config_files`, `processes`, `listening_ports`, `summary`. Sunucular ayrıca `_inventory.csv` dosyasında satır olarak yer alır; çıkış kodu yukarıdaki tabloya göre belirlenir.

Eski `mcp_discovery.py` tek başına çalıştırıldığında `mcp_inventory_out/` altına ayrı bir `mcp_inventory_*.json/.csv` raporu yazıyordu. Bu ayrı rapor biçimi ve yalnızca orada bulunan `--include-disabled` ile `--all-ports` seçenekleri artık yoktur; aynı MCP verisi yukarıdaki rapordan okunur.

## Betik ne yapar, ne yapmaz

- Tarama sırasında dosya değiştirmez veya silmez; yalnızca rapor klasörüne yazar.
- Sürüm ve envanter bilgisi için salt-okunur komutlar çalıştırır: bulunan AI CLI'ları için `--version`, ayrıca `npm ls -g`, `pip list`, `docker ps` gibi listeleme komutları.
- `--enumerate` verilmedikçe hiçbir MCP sunucusunu başlatmaz.
- `--probe`, `--enumerate` veya `--post-url` verilmedikçe ağ isteği göndermez (yalnızca kendi cihaz adını çözümler). `--probe` yalnızca yerel portlara HTTP GET atar; `--enumerate` konfigde tanımlı uzak MCP sunucularına da bağlanır.
- Yerel adreslere (`localhost`, `127.x.x.x`, `::1`) giden istekleri proxy'ye göndermez; cihazda proxy tanımlı olsa da doğrudan bağlanır. Uzak adreslere giden istekler sistemin proxy ayarını kullanır.
- Bulduğu anahtar ve token'ları rapora maskeli yazar (ilk/son birkaç karakter ve kısa bir hash).
- PII taramasında yalnızca sayıları ve maskeli örnekleri kaydeder.

Raporlar yine de hassastır: kullanıcı adları, dosya yolları, cihaz adı ve konfig ayrıntıları içerir. Rapor dosyalarını depoya eklemeyin. Örnek `.gitignore`:

```gitignore
ai_inventory_out/
# eski mcp_discovery.py çıktıları (klasörde kaldıysa)
mcp_inventory_out/
*_findings.csv
*_findings.ndjson
*_inventory.csv
*.cef
*_errors.log
__pycache__/
```

## Durum ve bilinen sınırlamalar

- **Python sürümü** sahte servisler ve sahte verilerle kurulan bir laboratuvarda Linux üzerinde test edildi. Gerçek macOS ve OpenCode kurulumlarında ayrıca doğrulanması önerilir.
- **PowerShell sürümü henüz hiçbir Windows makinede çalıştırılmadı**; yalnızca statik kontrolden geçti. Yaygınlaştırmadan önce bir pilot makinede deneyin; `_errors.log` oluşursa içindeki satır numaraları hatanın yerini gösterir.
- PowerShell sürümünün Python'dan bilinen farkları:
  - sqlite dosyaları (`opencode.db`, `state.vscdb`) ham metin olarak taranır; tablo sayıları boş gelir, oturum sayısı tahminidir.
  - Dosya izinleri ACL üzerinden değerlendirilir; credential dosyası Everyone / Authenticated Users / Users gruplarına açıksa bulgu üretilir.
  - Raporda `host.python` boş, `host.powershell` dolu gelir.
- YAML ve XML biçimli MCP konfiglerinden (Continue, Goose, JetBrains) sunucu listesi çıkarılmaz; yalnızca ham metinde credential aranır. Python'da `PyYAML` kuruluysa YAML dosyaları ayrıştırılır.
- Sunucu tarafında tanımlı bağlayıcılar ile WSL veya container içindeki MCP sunucuları uç noktadan görünmez.
- OpenCode'a ait bazı ayrıntılar (ortam değişkeni adları, oturum depolama düzeni, paylaşım adresleri) gerçek bir kurulumla doğrulanmadı.
- `--pii-scan` ile OpenCode oturum verisindeki PII bulgusu iki ayrı bölümden iki kez raporlanabilir.
- Çalışan bir prosesin komut satırında biçimi tanınmayan, konumsal olarak verilmiş bir parola maskelenemez.
- PowerShell betiğindeki bulgu kataloğu ve desenler Python kaynağından üretilmiştir. Python tarafında katalog değişirse PowerShell betiği de güncellenmelidir.

## Sürüm notları

- **2.2.1** — MCP keşif modülü (`mcp_discovery.py`) Python betiğinin içine gömüldü; Python tarafı tek dosya oldu. Yerel adreslere giden yoklamalar artık proxy'ye gönderilmiyor (Python'da düzeltme; PowerShell'de aynı kural sıkılaştırıldı). Rapor şeması (2.2) ve bulgu kimlikleri değişmedi.
- **2.2.0** — `skills` bölümü: dosya ve klasör özetleri, script taraması, onaylı liste karşılaştırması.
