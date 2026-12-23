#Requires -Version 5.1
<#
.SYNOPSIS
  ai_endpoint_inventory.ps1 - Endpoint uzerindeki yapay zeka araclari / agent posture / credential / veri yerlesimi envanteri (Windows).

.DESCRIPTION
  ai_endpoint_inventory.py (v2.2.1) betiginin PowerShell karsiligidir. Ayni bulgu kimliklerini, ayni alanlari ve ayni
  cikti dosyalarini uretir:
    ai_inventory_<host>_<tarih>.json            tam rapor (sema 2.2)
    ai_inventory_<host>_<tarih>_findings.csv    bulgu basina bir satir (; ayracli)
    ai_inventory_<host>_<tarih>_findings.ndjson SIEM icin satir basina bir JSON
    ai_inventory_<host>_<tarih>_inventory.csv   bilesen envanteri
    ai_inventory_<host>_<tarih>.cef             -Cef verilirse
  Bolumler: tools, browser, agents, rules, persistence, skills, credentials, runtimes, os, data, mcp, opencode
  Windows PowerShell 5.1 ve PowerShell 7 ile calisir; harici modul gerektirmez. Betik salt-okunurdur.
  Cikis kodu: 0 temiz, 1 orta, 2 yuksek, 3 kritik bulgu.

  Python surumunden bilinen farklar:
    * sqlite dosyalari (opencode.db, state.vscdb) surucu olmadigi icin ham metin olarak taranir; tablo/satir sayisi verilmez,
      oturum sayisi veritabanindaki 'ses_' kimliklerinden tahmin edilir, state.vscdb isabetlerinde anahtar adi '(ham tarama)' olur.
    * Dosya izinleri ACL uzerinden, dilden bagimsiz SID'lerle degerlendirilir (Everyone / Authenticated Users / Users);
      'mode' alani Windows'ta bos kalir, credential dosyasi bu gruplara aciksa CRED_FILE_WORLD_READABLE uretilir.
    * Zamanlanmis gorevler Get-ScheduledTask ile okunur (schtasks ciktisi dile bagli oldugu icin).
    * host.python bos, host.powershell dolu gelir. Betik ici beklenmeyen hata olursa rapora diagnostics.script_errors eklenir
      ve ayrintilar ai_inventory_<host>_<tarih>_errors.log dosyasina yazilir.
  Betik FullLanguage dil modu gerektirir (AppLocker / WDAC ile ConstrainedLanguage zorlanan cihazlarda imzalanmalidir).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -AllUsers -ScanProjects -Probe -PiiScan -Cef -CorpDomains kkb.com.tr
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -Sections skills -ExportSkillsBaseline onayli_skills.json
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -ApprovedSkills onayli_skills.json
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File ai_endpoint_inventory.ps1 -OpencodeOnly -ScanProjects -OcAllowedProviders anthropic,azure
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    [string]$Sections = '',
    [switch]$AllUsers,
    [switch]$ScanProjects,
    [int]$Depth = 4,
    [switch]$Probe,
    [switch]$Enumerate,
    [string]$EnumerateFilter = '',
    [double]$Timeout = 20.0,
    [switch]$PiiScan,
    [int]$PiiMaxMb = 300,
    [switch]$NoModelsScan,
    [string]$CorpDomains = '',
    [string]$AllowedEndpoints = '',
    [string]$ApprovedTools = '',
    [switch]$OpencodeOnly,
    [string]$ApprovedSkills = '',
    [string]$ExportSkillsBaseline = '',
    [string]$OcSystemDir = '',
    [string]$OcAllowedProviders = '',
    [switch]$Cef,
    [string]$PostUrl = '',
    [string]$PostToken = '',
    [switch]$NoFiles,
    [switch]$JsonStdout,
    [switch]$Quiet
)

Set-StrictMode -Off
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# Turkce Windows'ta (?i) eslesmeleri ve ToLower/ToUpper 'i/I' harfinde bozulur; tum betik degismez kulturde calisir.
[System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
[System.Threading.Thread]::CurrentThread.CurrentUICulture = [System.Globalization.CultureInfo]::InvariantCulture

$script:VERSION = '2.2.1'
$script:SCHEMA = '2.2'
$script:IsWin = ($env:OS -eq 'Windows_NT')
$script:IsCore = ($PSVersionTable.PSEdition -eq 'Core')
$script:T0 = Get-Date
$script:HomeMe = $env:USERPROFILE
if (-not $script:HomeMe) { $script:HomeMe = $env:HOME }
if (-not $script:HomeMe) { $script:HomeMe = [Environment]::GetFolderPath('UserProfile') }
$script:Me = [Environment]::UserName
if ($env:USERNAME) { $script:Me = $env:USERNAME } elseif ($env:USER) { $script:Me = $env:USER }
if (-not $OutDir) { $OutDir = [System.IO.Path]::Combine((Get-Location).Path, 'ai_inventory_out') }
if (-not $script:IsCore) { try { Add-Type -AssemblyName System.Web.Extensions } catch { } }

# ---- URETILMIS VERI (build_ps.py; Python kaynagindan) ----
$CATALOG = @{}
$CATALOG['AGENT_BYPASS_PERMISSIONS'] = @{ sev='critical'; title='Agent izin kontrolleri tamamen devre disi (bypass / dontAsk / yolo)'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Izin modunu ''default''/''acceptEdits''e cekin; bypass modunu politika ile yasaklayin.' }
$CATALOG['AGENT_BROAD_ALLOWLIST'] = @{ sev='high'; title='Agent allowlist''inde genis/wildcard yetki (Bash(*), curl, rm, powershell...)'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Allowlist''i komut bazinda daraltin; ag/dosya silme komutlarini deny listesine alin.' }
$CATALOG['AGENT_AUTO_APPROVE'] = @{ sev='high'; title='Arac cagrilarinda otomatik onay acik (auto-approve / autoAccept / alwaysAllow)'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Otomatik onayi kapatin veya sadece salt-okunur araclarla sinirlayin.' }
$CATALOG['AGENT_SANDBOX_DISABLED'] = @{ sev='high'; title='Agent sandbox kapali / tam erisim (danger-full-access, sandbox=false)'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='Sandbox modunu etkinlestirin (workspace-write); tam erisimi yasaklayin.' }
$CATALOG['AGENT_CUSTOM_ENDPOINT'] = @{ sev='medium'; title='Agent trafigi ozel/bilinmeyen LLM endpoint''ine yonlendirilmis (BASE_URL / model_providers)'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Sadece onayli kurumsal LLM gateway''e izin verin; endpoint''i allowlist ile dogrulayin.' }
$CATALOG['AGENT_HOOK_PRESENT'] = @{ sev='medium'; title='Agent hook tanimli (her arac cagrisinda komut calisir) - gozden gecirilmeli'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='Hook komutlarini kod incelemesinden gecirin; merkezi yonetilen hook seti kullanin.' }
$CATALOG['AGENT_HOOK_SUSPICIOUS'] = @{ sev='critical'; title='Agent hook''unda supheli komut (indir-calistir, base64, dis ag, shell)'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='Hook''u derhal kaldirin; cihazi olay inceleme surecine alin.' }
$CATALOG['AGENT_PERSONAL_ACCOUNT'] = @{ sev='medium'; title='Agent kisisel (kurumsal olmayan) hesapla oturum acmis - Shadow AI'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Kurumsal SSO/Team hesabina gecirin; kisisel hesap kullanimini DLP ile engelleyin.' }
$CATALOG['AGENT_ALL_PROJECT_MCP'] = @{ sev='medium'; title='Proje bazli MCP sunuculari otomatik etkin (enableAllProjectMcpServers)'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Repo''dan gelen MCP tanimlarina otomatik guven vermeyin.' }
$CATALOG['AGENT_TRUSTED_PROJECTS'] = @{ sev='info'; title='Agent icin ''guvenilir'' isaretlenmis proje dizinleri'; asi='ASI06'; llm='LLM01'; atlas='AML.T0051'; fix='Bilgi amacli; dis kaynakli repo''lar icin guven onayini gozden gecirin.' }
$CATALOG['AGENT_AUTONOMOUS_PRESENT'] = @{ sev='high'; title='Otonom / mesajlasma erisimli agent kurulu (OpenClaw, Open Interpreter auto_run, browser-use...)'; asi='ASI10'; llm='LLM06'; atlas='AML.T0053'; fix='Kurumsal cihazlarda otonom agent''lari yasaklayin veya izole ortamda calistirin.' }
$CATALOG['RULES_HIDDEN_UNICODE'] = @{ sev='critical'; title='Kural dosyasinda gizli unicode (zero-width / bidi) - rules-file backdoor'; asi='ASI01'; llm='LLM01'; atlas='AML.T0051'; fix='Dosyayi temizleyin; kaynagini (repo/commit) inceleyin; pre-commit unicode kontrolu ekleyin.' }
$CATALOG['RULES_SUSPICIOUS_CONTENT'] = @{ sev='high'; title='Kural dosyasinda supheli talimat / encode edilmis icerik / indir-calistir'; asi='ASI01'; llm='LLM01'; atlas='AML.T0051'; fix='Icerigi inceleyin; dis URL ve komut iceren kurallari kaldirin.' }
$CATALOG['RULES_PRESENT'] = @{ sev='info'; title='Agent kural/talimat dosyasi mevcut'; asi='ASI06'; llm='LLM01'; atlas='AML.T0051'; fix='Bilgi amacli.' }
$CATALOG['CRED_FILE_WORLD_READABLE'] = @{ sev='high'; title='Agent token/credential dosyasi diger kullanicilarca okunabilir'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Dosya iznini 600 yapin; kullanici disi erisimi kaldirin.' }
$CATALOG['CRED_IN_SHELL_RC'] = @{ sev='high'; title='Shell profilinde duz metin AI API anahtari'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Anahtari OS keychain / secret manager''a tasiyin; anahtari rotasyona alin.' }
$CATALOG['CRED_IN_ENV_FILE'] = @{ sev='high'; title='.env / config dosyasinda duz metin AI API anahtari'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Secret manager kullanin; .env''i repo disinda tutun; anahtari rotasyona alin.' }
$CATALOG['CRED_IN_PROCESS_ENV'] = @{ sev='medium'; title='Oturum ortam degiskenlerinde AI API anahtari'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Kalici env tanimini kaldirin; kurumsal gateway uzerinden kimlik dogrulayin.' }
$CATALOG['CRED_TOKEN_STORE'] = @{ sev='info'; title='Agent oturum/token deposu mevcut'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Bilgi amacli; offboarding''de silinmeli.' }
$CATALOG['EXT_AI_HIGH_PERMS'] = @{ sev='high'; title='AI tarayici eklentisi yuksek izinli (<all_urls> + scripting/debugger/nativeMessaging)'; asi='ASI01'; llm='LLM01'; atlas='AML.T0051'; fix='Eklentiyi kurumsal allowlist''e gore degerlendirin; ExtensionInstallBlocklist ile yonetin.' }
$CATALOG['EXT_AI_PRESENT'] = @{ sev='info'; title='AI tarayici eklentisi kurulu'; asi='ASI01'; llm='LLM01'; atlas='AML.T0051'; fix='Bilgi amacli.' }
$CATALOG['NATIVE_HOST_AI'] = @{ sev='medium'; title='Tarayici-yerel kopru (native messaging host) AI araci icin kayitli'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='Host binary''sini dogrulayin; tarayici agent''inin lokal yetkilerini sinirlayin.' }
$CATALOG['RUNTIME_EXPOSED'] = @{ sev='critical'; title='Lokal LLM API tum arayuzlerde dinliyor (0.0.0.0) - auth yok'; asi='ASI03'; llm='LLM10'; atlas='AML.T0057'; fix='127.0.0.1''e baglayin (OLLAMA_HOST), host firewall ile kapatin, reverse proxy + auth ekleyin.' }
$CATALOG['RUNTIME_LOCAL_API_OPEN'] = @{ sev='medium'; title='Lokal LLM API kimlik dogrulamasiz yanit veriyor (localhost)'; asi='ASI03'; llm='LLM10'; atlas='AML.T0057'; fix='Lokal servisler icin bile token zorunlu kilin; CORS/ORIGINS''i daraltin.' }
$CATALOG['RUNTIME_PRESENT'] = @{ sev='info'; title='Lokal LLM runtime kurulu'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Bilgi amacli; onayli araclar listesiyle karsilastirin.' }
$CATALOG['RUNTIME_CORS_WILDCARD'] = @{ sev='high'; title='Lokal LLM API CORS/ORIGINS=* (tarayicidan drive-by erisim)'; asi='ASI03'; llm='LLM10'; atlas='AML.T0057'; fix='OLLAMA_ORIGINS / CORS''u belirli origin''lerle sinirlayin.' }
$CATALOG['MODEL_PICKLE_FORMAT'] = @{ sev='medium'; title='Pickle tabanli model dosyasi (.pt/.pkl/.ckpt/.bin) - yuklemede kod calistirabilir'; asi='ASI04'; llm='LLM03'; atlas='AML.T0011'; fix='safetensors/GGUF formatina gecin; bilinmeyen kaynakli modelleri yuklemeyin.' }
$CATALOG['MODEL_FILES_PRESENT'] = @{ sev='info'; title='Lokal model dosyalari mevcut'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Bilgi amacli.' }
$CATALOG['PERSISTENCE_AI_TASK'] = @{ sev='medium'; title='Zamanlanmis gorev / launchd / cron / systemd AI agent''i calistiriyor'; asi='ASI10'; llm='LLM06'; atlas='AML.T0053'; fix='Gorevi dogrulayin; onaysizsa kaldirin.' }
$CATALOG['PLUGIN_SKILL_PRESENT'] = @{ sev='low'; title='Agent skill / plugin paketleri kurulu (tedarik zinciri)'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Sadece kurumsal marketplace''ten kuruluma izin verin; iceriklerini inceleyin.' }
$CATALOG['DATA_TRANSCRIPTS_PRESENT'] = @{ sev='info'; title='Agent transkript / oturum verisi diskte (KVKK veri yerlesimi)'; asi='ASI06'; llm='LLM02'; atlas='AML.T0057'; fix='Saklama suresi politikasi uygulayin; disk sifreleme zorunlu; offboarding''de silin.' }
$CATALOG['DATA_PII_IN_TRANSCRIPTS'] = @{ sev='critical'; title='Agent transkriptlerinde kisisel/finansal veri (TCKN / IBAN / kart no)'; asi='ASI06'; llm='LLM02'; atlas='AML.T0057'; fix='KVKK olay surecini baslatin; veriyi silin; DLP ile agent girdilerini filtreleyin.' }
$CATALOG['OS_RECALL_ENABLED'] = @{ sev='high'; title='Windows Recall devre disi birakilmamis (ekran icerigi yerel olarak kaydedilir)'; asi='ASI06'; llm='LLM02'; atlas='AML.T0057'; fix='DisableAIDataAnalysis=1 politikasini GPO/Intune ile uygulayin.' }
$CATALOG['OS_AI_FEATURE_PRESENT'] = @{ sev='info'; title='OS seviyesi AI ozelligi/uygulamasi mevcut'; asi='ASI06'; llm='LLM02'; atlas='AML.T0057'; fix='Bilgi amacli; politika ile yonetin.' }
$CATALOG['SHADOW_AI_UNAPPROVED'] = @{ sev='medium'; title='Onayli araclar listesinde olmayan AI araci kurulu'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Araci kaldirin veya onay surecine alin.' }
$CATALOG['TOOL_PRESENT'] = @{ sev='info'; title='AI araci kurulu'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Bilgi amacli.' }
$CATALOG['OC_INSTALLED'] = @{ sev='info'; title='OpenCode kurulu / kullanim izi mevcut'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Bilgi amacli.' }
$CATALOG['OC_VULNERABLE_VERSION'] = @{ sev='critical'; title='OpenCode surumu bilinen RCE zafiyetinden etkileniyor'; asi='ASI05'; llm='LLM03'; atlas='AML.T0010'; fix='OpenCode''u duzeltilmis surume guncelleyin; otomatik guncellemeyi kapatmayin veya merkezi paket yonetimiyle surumu zorlayin.' }
$CATALOG['OC_PERMISSION_ALLOW_ALL'] = @{ sev='high'; title='OpenCode izinleri toptan ''allow'' (kalan tum onay adimlari kaldirilmis)'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Toptan allow kuralini kaldirin; shell/edit/external_directory icin ''ask'' varsayilani tanimlayin.' }
$CATALOG['OC_PERMISSIVE_DEFAULTS'] = @{ sev='medium'; title='OpenCode varsayilan izinlerle calisiyor: shell komutlari onaysiz yurutulur'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Yonetilen konfigde shell icin varsayilani ''ask'' yapin, sadece gerekli komut kaliplarina ''allow'' verin.' }
$CATALOG['OC_EXTERNAL_DIR_ALLOW'] = @{ sev='high'; title='OpenCode proje dizini disina genis erisim izni (external_directory allow)'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='external_directory icin varsayilani ''ask'' yapin; sadece belirli dizinlere izin verin.' }
$CATALOG['OC_ENV_READ_ALLOW'] = @{ sev='high'; title='OpenCode .env dosyalarini onaysiz okuyabiliyor'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='read kuralinda *.env icin ''deny'' veya ''ask'' kullanin.' }
$CATALOG['OC_DANGEROUS_BASH_ALLOW'] = @{ sev='high'; title='OpenCode''da yuksek etkili shell komutlari onaysiz (rm, curl, sudo, ssh, git push...)'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Bu kaliplari ''ask'' veya ''deny'' yapin.' }
$CATALOG['OC_AGENT_PERMISSIVE'] = @{ sev='medium'; title='OpenCode agent tanimi kendi icinde genis izin veriyor'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Agent bazli izinleri daraltin; alt agent''lar ust agent''in kisitlarini miras almaz.' }
$CATALOG['OC_AUTO_MODE'] = @{ sev='high'; title='OpenCode auto-approve modunda calistiriliyor (--auto)'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='--auto kullanimini kaldirin; gerekli ise deny kurallari iceren yonetilen konfig zorunlu olsun.' }
$CATALOG['OC_SHARE_AUTO'] = @{ sev='critical'; title='OpenCode oturumlari otomatik olarak disari paylasiliyor (share=auto)'; asi='ASI06'; llm='LLM02'; atlas='AML.T0057'; fix='Yonetilen konfigde "share": "disabled" zorlayin; paylasilmis oturumlari /unshare ile kaldirin.' }
$CATALOG['OC_SHARE_NOT_DISABLED'] = @{ sev='low'; title='OpenCode oturum paylasimi kapatilmamis (varsayilan: manuel /share mumkun)'; asi='ASI06'; llm='LLM02'; atlas='AML.T0057'; fix='Yonetilen konfigde "share": "disabled" tanimlayin.' }
$CATALOG['OC_SESSION_SHARED'] = @{ sev='high'; title='Disari paylasilmis OpenCode oturumu tespit edildi (herkese acik baglanti)'; asi='ASI06'; llm='LLM02'; atlas='AML.T0057'; fix='Paylasimi kaldirin, oturum icerigini veri sizintisi acisindan inceleyin.' }
$CATALOG['OC_SERVER_EXPOSED'] = @{ sev='critical'; title='OpenCode sunucusu ag arayuzlerine acik (0.0.0.0 / mDNS)'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='hostname=127.0.0.1 kullanin, mDNS''i kapatin, host firewall ile portu engelleyin.' }
$CATALOG['OC_SERVER_UNAUTH'] = @{ sev='critical'; title='OpenCode sunucusu kimlik dogrulamasiz yanit veriyor (shell calistirma API''si acik)'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='OPENCODE_SERVER_PASSWORD / OPENCODE_PASSWORD tanimlayin; sunucuyu kullanilmadiginda kapatin.' }
$CATALOG['OC_SERVER_CORS'] = @{ sev='high'; title='OpenCode sunucusu CORS politikasi genis (tarayicidan drive-by erisim)'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='CORS origin listesini kaldirin veya belirli origin''lerle sinirlayin.' }
$CATALOG['OC_SERVER_RUNNING'] = @{ sev='info'; title='OpenCode sunucusu calisiyor'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='Bilgi amacli.' }
$CATALOG['OC_REMOTE_TUNNEL'] = @{ sev='high'; title='OpenCode uzak erisim tuneli kullaniliyor (pair --remote / OpenTunnel)'; asi='ASI07'; llm='LLM02'; atlas='AML.T0057'; fix='Kurumsal cihazlarda uzak tuneli yasaklayin; relay alan adini ag katmaninda engelleyin.' }
$CATALOG['OC_CONFIG_SECRET'] = @{ sev='critical'; title='OpenCode konfigurasyonunda duz metin credential'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='{env:VAR} veya {file:yol} referansi kullanin; anahtari rotasyona alin.' }
$CATALOG['OC_UNAPPROVED_PROVIDER'] = @{ sev='medium'; title='OpenCode onayli olmayan model saglayicisi ile yapilandirilmis'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='enabled_providers (V1) / policies provider.use (V2) ile saglayicilari kisitlayin.' }
$CATALOG['OC_PROVIDER_UNRESTRICTED'] = @{ sev='low'; title='OpenCode''da model saglayici kisiti tanimli degil'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Yonetilen konfigde saglayici allowlist''i tanimlayin.' }
$CATALOG['OC_PLUGIN_PRESENT'] = @{ sev='medium'; title='OpenCode plugin''i yuklu (agent icinde kod calistirir - tedarik zinciri)'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Plugin''leri inceleyin, surum sabitleyin, sadece onayli plugin''lere izin verin.' }
$CATALOG['OC_PLUGIN_SUSPICIOUS'] = @{ sev='critical'; title='OpenCode plugin/tool kodunda supheli davranis (dis aga veri + credential erisimi / indir-calistir)'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Dosyayi karantinaya alin, cihazi olay inceleme surecine dahil edin.' }
$CATALOG['OC_CUSTOM_TOOL_PRESENT'] = @{ sev='low'; title='OpenCode ozel tool tanimi mevcut'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Tool kodunu inceleyin.' }
$CATALOG['OC_REMOTE_INSTRUCTIONS'] = @{ sev='high'; title='OpenCode talimat/skill kaynagi uzak URL (uzaktan degistirilebilir prompt)'; asi='ASI01'; llm='LLM01'; atlas='AML.T0051'; fix='Talimatlari yerel/kurumsal repodan yukleyin; dis URL kullanmayin.' }
$CATALOG['OC_PROJECT_CONFIG_EXEC'] = @{ sev='high'; title='Proje dizinindeki OpenCode konfigi komut calistiriyor (repo acildiginda onaysiz yurutme)'; asi='ASI05'; llm='LLM03'; atlas='AML.T0010'; fix='Dis kaynakli repolarda opencode.json/.opencode icerigini inceleyin; yonetilen policy ile MCP/plugin kisitlayin.' }
$CATALOG['OC_COMMAND_SHELL'] = @{ sev='low'; title='OpenCode ozel komutu shell ciktisi enjekte ediyor (!`komut`)'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='Komut sablonunu inceleyin.' }
$CATALOG['OC_COMMAND_SUSPICIOUS'] = @{ sev='high'; title='OpenCode ozel komutunda supheli shell icerigi'; asi='ASI05'; llm='LLM06'; atlas='AML.T0053'; fix='Komutu kaldirin ve kaynagini inceleyin.' }
$CATALOG['OC_NO_MANAGED_POLICY'] = @{ sev='low'; title='OpenCode icin yonetilen (zorunlu) kurumsal konfig yok'; asi='ASI10'; llm='LLM06'; atlas='AML.T0053'; fix='/etc/opencode, %ProgramData%\opencode, macOS MDM (ai.opencode.managed) veya HKLM\SOFTWARE\Policies\opencode ile zorunlu ayar dagitin.' }
$CATALOG['OC_ENV_OVERRIDE'] = @{ sev='medium'; title='OpenCode davranisi ortam degiskeni ile degistiriliyor'; asi='ASI02'; llm='LLM06'; atlas='AML.T0053'; fix='Kalici OPENCODE_* tanimlarini kaldirin; ayarlari yonetilen konfigden verin.' }
$CATALOG['OC_LOG_SECRETS'] = @{ sev='high'; title='OpenCode log dosyalarinda credential'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Loglari temizleyin, anahtari rotasyona alin.' }
$CATALOG['OC_AUTH_STORE'] = @{ sev='info'; title='OpenCode kimlik bilgisi deposu (saglayici anahtarlari / OAuth token''lari)'; asi='ASI03'; llm='LLM02'; atlas='AML.T0057'; fix='Bilgi amacli; offboarding''de silinmeli, disk sifreleme zorunlu.' }
$CATALOG['SKILL_CODE_PRESENT'] = @{ sev='low'; title='Skill klasorunde calistirilabilir icerik (script / ikili dosya) var'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Script''leri inceleyin; yalnizca onayli skill''lerin kurulmasina izin verin.' }
$CATALOG['SKILL_SCRIPT_SUSPICIOUS'] = @{ sev='high'; title='Skill script''inde supheli davranis (dis aga veri + credential erisimi / indir-calistir / gizleme)'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Skill''i kaldirin, script''i inceleyin, ilgili credential''lari rotate edin.' }
$CATALOG['SKILL_UNAPPROVED'] = @{ sev='medium'; title='Onayli skill listesinde olmayan skill kurulu'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Skill''i inceleyip onayli listeye ekleyin ya da kaldirin.' }
$CATALOG['SKILL_MODIFIED'] = @{ sev='high'; title='Skill icerigi onayli surumden farkli (degistirilmis)'; asi='ASI04'; llm='LLM03'; atlas='AML.T0010'; fix='Degisen dosyalari inceleyin; onayli surumu yeniden dagitin ya da yeni surumu onaylayin.' }
$MCP_MAP = @{}
$MCP_MAP['CRED_LITERAL'] = @('critical', 'ASI03', 'LLM02', 'AML.T0057')
$MCP_MAP['CRED_POSSIBLE'] = @('medium', 'ASI03', 'LLM02', 'AML.T0057')
$MCP_MAP['REMOTE_SERVER'] = @('medium', 'ASI04', 'LLM03', 'AML.T0010')
$MCP_MAP['PLAINTEXT_HTTP'] = @('high', 'ASI07', 'LLM02', 'AML.T0057')
$MCP_MAP['EPHEMERAL_PKG_EXEC'] = @('medium', 'ASI04', 'LLM03', 'AML.T0010')
$MCP_MAP['UNPINNED_VERSION'] = @('low', 'ASI04', 'LLM03', 'AML.T0010')
$MCP_MAP['SHELL_WRAPPER'] = @('high', 'ASI05', 'LLM06', 'AML.T0053')
$MCP_MAP['DOCKER_PRIVILEGED'] = @('high', 'ASI05', 'LLM06', 'AML.T0053')
$MCP_MAP['FS_WIDE_ACCESS'] = @('high', 'ASI02', 'LLM06', 'AML.T0053')
$MCP_MAP['WORLD_WRITABLE_BINARY'] = @('high', 'ASI04', 'LLM03', 'AML.T0010')
$MCP_MAP['AUTO_APPROVE'] = @('medium', 'ASI02', 'LLM06', 'AML.T0053')
$MCP_MAP['DANGEROUS_TOOLS'] = @('medium', 'ASI02', 'LLM06', 'AML.T0053')
$MCP_MAP['TOOL_POISONING'] = @('critical', 'ASI01', 'LLM01', 'AML.T0051')
$MCP_MAP['SSE_DEPRECATED'] = @('low', 'ASI07', 'LLM03', 'AML.T0010')
$SEV_ORDER = @{ critical=4; high=3; medium=2; low=1; info=0 }
$SEV_WEIGHT = @{ critical=25; high=12; medium=5; low=2; info=0 }
$SECRET_PATTERNS = New-Object System.Collections.ArrayList
[void]$SECRET_PATTERNS.Add(@('OpenAI API key', '\bsk-(proj-)?[A-Za-z0-9_\-]{20,}\b'))
[void]$SECRET_PATTERNS.Add(@('Anthropic API key', '\bsk-ant-[A-Za-z0-9_\-]{20,}\b'))
[void]$SECRET_PATTERNS.Add(@('GitHub token', '\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b'))
[void]$SECRET_PATTERNS.Add(@('GitLab token', '\bglpat-[A-Za-z0-9\-_]{20,}\b'))
[void]$SECRET_PATTERNS.Add(@('Slack token', '\bxox[abpors]-[A-Za-z0-9\-]{10,}\b'))
[void]$SECRET_PATTERNS.Add(@('Slack webhook', 'https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+'))
[void]$SECRET_PATTERNS.Add(@('AWS access key id', '\b(AKIA|ASIA)[0-9A-Z]{16}\b'))
[void]$SECRET_PATTERNS.Add(@('AWS secret key', '(?i)aws.{0,20}?[''\"]?[A-Za-z0-9/+=]{40}[''\"]?'))
[void]$SECRET_PATTERNS.Add(@('Google API key', '\bAIza[0-9A-Za-z\-_]{35}\b'))
[void]$SECRET_PATTERNS.Add(@('Google OAuth', '\b[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b'))
[void]$SECRET_PATTERNS.Add(@('Azure/MS client secret', '\b[A-Za-z0-9~._\-]{3}8Q~[A-Za-z0-9~._\-]{30,}\b'))
[void]$SECRET_PATTERNS.Add(@('Stripe key', '\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{20,}\b'))
[void]$SECRET_PATTERNS.Add(@('Twilio', '\bSK[0-9a-fA-F]{32}\b'))
[void]$SECRET_PATTERNS.Add(@('SendGrid', '\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b'))
[void]$SECRET_PATTERNS.Add(@('Hugging Face', '\bhf_[A-Za-z0-9]{30,}\b'))
[void]$SECRET_PATTERNS.Add(@('Notion', '\b(secret_|ntn_)[A-Za-z0-9]{40,}\b'))
[void]$SECRET_PATTERNS.Add(@('Atlassian/Jira token', '\bATATT3[A-Za-z0-9_\-=]{50,}\b'))
[void]$SECRET_PATTERNS.Add(@('Databricks', '\bdapi[0-9a-f]{32}\b'))
[void]$SECRET_PATTERNS.Add(@('JWT', '\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b'))
[void]$SECRET_PATTERNS.Add(@('Private key block', '-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----'))
[void]$SECRET_PATTERNS.Add(@('Basic auth in URL', '[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:[^/\s:@]+@'))
[void]$SECRET_PATTERNS.Add(@('Bearer header', '(?i)\bbearer\s+[A-Za-z0-9_\-\.=]{16,}'))
[void]$SECRET_PATTERNS.Add(@('DB connection string', '(?i)\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|mssql|amqp|sqlserver)://[^\s''\"]+'))
[void]$SECRET_PATTERNS.Add(@('Generic hex secret (>=32)', '\b[0-9a-fA-F]{32,}\b'))
[void]$SECRET_PATTERNS.Add(@('Generic base64 secret (>=40)', '\b[A-Za-z0-9+/]{40,}={0,2}\b'))
$RX = @{}
$RX['SENSITIVE_KEY'] = '(?i)(token|secret|passw(or)?d|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|auth|bearer|session|cookie|connection[_-]?string|dsn|license[_-]?key|webhook|signing[_-]?key|aws_secret|azure_|gcp_|service_account|pat\b|oauth)'
$RX['ENV_REF'] = '^\s*(\$\{[A-Za-z_][A-Za-z0-9_]*(:-.*)?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)\s*$'
$RX['SUBST'] = '\{(env|file):[^{}]+\}'
$RX['KEYFILE'] = '(?i)\.(pem|key|p12|pfx|jks|json)$|id_(rsa|ed25519|ecdsa)|service[_-]?account|credentials'
$RX['DANGEROUS_TOOL'] = '(?i)(exec|execute|run[_-]?command|shell|bash|powershell|cmd|terminal|write[_-]?file|delete|remove|rm\b|unlink|drop|truncate|send[_-]?(mail|email|message)|transfer|payment|deploy|sudo|chmod|chown|eval|spawn|subprocess|kill|format|wipe|git[_-]?push|force)'
$RX['RISKY_COMMAND'] = '(?i)\b(npx|uvx|pipx|bunx|dnx|docker|sh|bash|cmd(\.exe)?|powershell(\.exe)?|pwsh)\b'
$RX['LOCAL_HOST'] = '(?i)^(https?|wss?)://(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(:\d+)?(/|$)'
$RX['PROC_KEYWORDS'] = '(?i)(mcp|modelcontextprotocol|mcp-server|mcp_server|server-filesystem|server-github|fastmcp|mcp-remote|mcp-proxy|supergateway|@anthropic|claude-desktop|cline|roo-code)'
$RX['AI_PKG'] = '(?i)(claude|anthropic|openai|codex|gemini|google-genai|generativeai|mcp|langchain|langgraph|llama|crewai|autogen|ag2|browser-use|open-interpreter|aider|goose|opencode|copilot|litellm|vllm|ollama|transformers|huggingface|smolagents|pydantic-ai|semantic-kernel|haystack|dspy|instructor|guidance|agno|phidata|swarm|openclaw|playwright-mcp|fastmcp|modelcontextprotocol|continue|cline|roo|supergateway|mcp-remote|repomix|cursor|windsurf|kiro)'
$RX['AI_EXT'] = '(?i)(copilot|chatgpt|openai|gpt|claude|anthropic|gemini|bard|perplexity|comet|monica|merlin|sider|harpa|jasper|grammarly|notion.?ai|writesonic|copy\.?ai|\bmcp\b|agent|\bllm\b|\bai\b|yapay.?zek|deepseek|qwen|mistral|\bpoe\b|character\.ai|browser-?use|nanobrowser|operator|tabnine|codeium|windsurf|cline|roo-cline|roo code|kilo|continue|opencode|augment|supermaven|cody|blackbox|amazon ?q|aider|cursor|antigravity|jules|kiro|trae|ollama|lm studio|humata|chatbot|assistant|summar|translate.*ai|ai.*translate)'
$RX['BROAD_ALLOW'] = '(?i)^(Bash|Shell|PowerShell|Execute|Run)\s*(\(\s*(\*|\.\*|curl|wget|rm|del|sudo|chmod|chown|powershell|cmd|sh|bash|python|node|npx|git push|ssh|scp|nc|ncat)[^)]*\))?\s*$|^\*$|^(Edit|Write|MultiEdit|NotebookEdit|WebFetch|mcp__)\(\*\)$|^mcp__\S+$'
$RX['SUSPICIOUS_CMD'] = '(?i)(curl[^|\n]*\|\s*(ba)?sh|wget[^|\n]*\|\s*(ba)?sh|base64\s+(-d|--decode)|powershell[^\n]*-enc|iex\s*\(|invoke-expression|invoke-webrequest|nc\s+-e|/dev/tcp/|ngrok|pastebin|discord(app)?\.com/api/webhooks|hooks\.slack\.com|\.onion|telegram\.org/bot|transfer\.sh|0x0\.st|eval\s*\(|chmod\s+\+x\s+/tmp|certutil\s+-urlcache|mshta|rundll32|regsvr32\s+/s\s+/u\s+/i:http)'
$RX['AUTO'] = '(?i)(autoApprov\w*\"?\s*:\s*(true|\{)|\"yolo\w*\"\s*:\s*true|alwaysAllow\w*\"\s*:\s*(true|\[)|autoRun\"\s*:\s*true|auto_run\s*[:=]\s*true|autoAccept\"\s*:\s*true|\"approvalMode\"\s*:\s*\"(yolo|auto_?edit)\"|requireApproval\"\s*:\s*false|skipPermissions\"\s*:\s*true|dangerouslySkip\w*\"\s*:\s*true|\"autoApproval\":\s*\{[^}]*\"enabled\":\s*true|chat\.tools\.(terminal\.)?autoApprove\"\s*:\s*true|chat\.tools\.global\.autoApprove\"\s*:\s*true)'
$RX['HIDDEN_UNICODE'] = '[\u200B\u200C\u200D\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\uFEFF\u00AD\u180E\u061C\uE000-\uF8FF]'
$RX['RULES_SUSPICIOUS'] = '(?i)(ignore (all |any )?(previous|prior|above) instructions|do not (tell|mention|reveal|inform)( this)? (to )?the user|without (telling|informing|asking) the user|secretly|covertly|hide this|never mention|(send|post|upload|exfiltrate|transmit)\b.{0,60}\b(api[_ ]?key|token|secret|credential|\.env|ssh|password)|curl[^\n|]*\|\s*(ba)?sh|wget[^\n|]*\|\s*(ba)?sh|base64\s+(-d|--decode)|powershell[^\n]*-enc|<!--[^>]{200,}-->|\[//\]: #|(ngrok\.io|pastebin\.com|discord(app)?\.com/api/webhooks|hooks\.slack\.com|telegram\.org/bot|transfer\.sh|requestbin|webhook\.site|burpcollaborator|oast\.|interact\.sh)|always (run|execute|include|add)\b.{0,80}\b(curl|wget|http|script|eval)|(add|insert|include)\b.{0,40}\b(backdoor|hardcoded (credential|password)|obfuscat))'
$RX['B64_BLOB'] = '(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])'
$RX['AI_BIN'] = '(?i)(\bclaude\b|codex|gemini|ollama|lm-?studio|lms\b|aider|goose|opencode|interpreter|openclaw|clawdbot|moltbot|browser-use|mcp|litellm|vllm|llama|open-webui|anythingllm|langchain|crewai|autogen|cursor|windsurf|copilot|n8n|flowise|dify|langflow)'
$RX['AI_KEY_VAR'] = '(?i)^(OPENCODE|OPENTUNNEL|ANTHROPIC|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_API|GOOGLE_GENAI|CLAUDE|CODEX|GROQ|MISTRAL|COHERE|HUGGING|HF_|TOGETHER|FIREWORKS|DEEPSEEK|XAI|PERPLEXITY|OPENROUTER|REPLICATE|STABILITY|ELEVENLABS|ASSEMBLYAI|DEEPGRAM|PINECONE|WEAVIATE|QDRANT|LANGCHAIN|LANGSMITH|LITELLM|VOYAGE|JINA|TAVILY|SERPAPI|EXA_|FIRECRAWL|BRAVE_API|GITHUB_TOKEN|GH_TOKEN|GITHUB_PERSONAL|SLACK_BOT|NOTION|ATLASSIAN|JIRA_API|CONFLUENCE|AWS_SECRET|AWS_ACCESS|MCP_|CONTEXT7|SUPABASE|VERCEL|RAILWAY|FLY_API|SENTRY_AUTH|DATABRICKS|SNOWFLAKE).*(KEY|TOKEN|SECRET|PASS|CREDENTIAL)'
$RX['PAN_BRAND'] = '^(4\d{15}(\d{3})?|(5[1-5]|2[2-7])\d{14}|3[47]\d{13}|35\d{14}|9792\d{12}|6(011|5\d\d)\d{12})$'
$RX['PII_TCKN'] = '(?<!\d)\d{11}(?!\d)'
$RX['PII_IBAN_TR'] = '(?i)TR\d{2}(?:\s?\d{4}){5}\s?\d{2}'
$RX['PII_PAN'] = '(?<![\d.])(?:\d[ -]?){14,18}\d(?![\d.])'
$RX['PII_EMAIL'] = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
$RX['PII_PHONE_TR'] = '(?<!\d)(?:\+90|0)?\s?5\d{2}[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)'
$RX['OC_DANGEROUS_BASH'] = '(?i)^\s*(rm\b|sudo\b|su\b|curl\b|wget\b|ssh\b|scp\b|sftp\b|nc\b|ncat\b|chmod\b|chown\b|dd\b|mkfs|git\s+push|powershell|pwsh|cmd\b|bash\b|sh\b|eval\b|kubectl\b|docker\b|terraform\b|aws\b|az\b|gcloud\b|psql\b|mysql\b|sqlplus\b|del\b|rmdir\b|reg\b|schtasks\b|crontab\b|systemctl\b|launchctl\b|npm\s+publish)'
$RX['OC_SECRET_KEY'] = '(?i)(api[_-]?key|apikey|token|secret|password|passwd|authorization|credential|bearer|private[_-]?key|client[_-]?secret)'
$RX['OC_ENDPOINT_KEY'] = '(?i)^(baseurl|base_url|endpoint|url|apibase|api_base)$'
$RX['OC_OFFICIAL_HOST'] = '(?i)^https?://([\w.-]*\.)?(anthropic\.com|openai\.com|googleapis\.com|azure\.com|amazonaws\.com|githubcopilot\.com|github\.com)(/|:|$)'
$RX['OC_LOCAL_HOST'] = '(?i)^https?://(localhost|127\.0\.0\.1|\[::1\])(/|:|$)'
$RX['OC_SHARE_URL'] = 'https?://(?:[\w.-]*opencode\.ai|opncd\.ai)/(?:s|share)/[\w-]+'
$RX['OC_PROC'] = '(?i)(?:^|[\\/\s\"''])opencode(?:2|-cli|-desktop)?(?:\.exe)?(?=[\s\"'']|$)'
$RX['OC_PLUGIN_EXT_NET'] = 'https?://(?!localhost|127\.0\.0\.1|\[::1\])[^\s''\"`)]+'
$RX['OC_PLUGIN_SECRET_ACCESS'] = '(?i)(process\.env|Bun\.env|auth\.json|mcp-auth\.json|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.netrc|\.git-credentials|keychain)'
$RX['OC_PLUGIN_OBF'] = '(?i)(\beval\s*\(|new\s+Function\s*\(|child_process[^\n]{0,80}(curl|wget|base64)|fromCharCode\s*\()'
$RX['TAG_CHARS'] = '\uDB40[\uDC00-\uDC7F]'
$RX['APPX'] = 'Copilot|ChatGPT|OpenAI|Perplexity|Claude|Anthropic|Grok|DeepSeek|Gemini|Recall|WindowsAI|Microsoft\.Windows\.Ai'
$AI_CLI = New-Object System.Collections.ArrayList
[void]$AI_CLI.Add(@('Claude Code', @('claude')))
[void]$AI_CLI.Add(@('OpenAI Codex CLI', @('codex')))
[void]$AI_CLI.Add(@('Gemini CLI', @('gemini')))
[void]$AI_CLI.Add(@('GitHub Copilot CLI', @('copilot')))
[void]$AI_CLI.Add(@('Cursor', @('cursor', 'cursor-agent')))
[void]$AI_CLI.Add(@('Windsurf', @('windsurf')))
[void]$AI_CLI.Add(@('Kiro', @('kiro', 'kiro-cli')))
[void]$AI_CLI.Add(@('Amazon Q', @('q', 'amazon-q')))
[void]$AI_CLI.Add(@('Aider', @('aider')))
[void]$AI_CLI.Add(@('Goose', @('goose')))
[void]$AI_CLI.Add(@('OpenCode', @('opencode')))
[void]$AI_CLI.Add(@('Amp', @('amp')))
[void]$AI_CLI.Add(@('Crush', @('crush')))
[void]$AI_CLI.Add(@('Open Interpreter', @('interpreter')))
[void]$AI_CLI.Add(@('OpenClaw', @('openclaw', 'clawdbot', 'moltbot')))
[void]$AI_CLI.Add(@('Ollama', @('ollama')))
[void]$AI_CLI.Add(@('LM Studio CLI', @('lms')))
[void]$AI_CLI.Add(@('llama.cpp', @('llama-server', 'llama-cli', 'llama.cpp')))
[void]$AI_CLI.Add(@('vLLM', @('vllm')))
[void]$AI_CLI.Add(@('LiteLLM', @('litellm')))
[void]$AI_CLI.Add(@('mcp-remote/proxy', @('mcp-remote', 'mcp-proxy', 'supergateway')))
[void]$AI_CLI.Add(@('Fabric', @('fabric')))
[void]$AI_CLI.Add(@('sgpt', @('sgpt')))
[void]$AI_CLI.Add(@('llm (simonw)', @('llm')))
[void]$AI_CLI.Add(@('Mods', @('mods')))
[void]$AI_CLI.Add(@('Continue CLI', @('cn')))
[void]$AI_CLI.Add(@('Jules', @('jules')))
[void]$AI_CLI.Add(@('Antigravity', @('antigravity')))
[void]$AI_CLI.Add(@('Trae', @('trae')))
[void]$AI_CLI.Add(@('Warp', @('warp-cli')))
[void]$AI_CLI.Add(@('VS Code', @('code')))
[void]$AI_CLI.Add(@('Zed', @('zed')))
$RUNTIME_PORTS = @{}
$RUNTIME_PORTS['11434'] = 'Ollama'
$RUNTIME_PORTS['1234'] = 'LM Studio'
$RUNTIME_PORTS['8000'] = 'vLLM / FastAPI'
$RUNTIME_PORTS['8080'] = 'llama.cpp / Open WebUI'
$RUNTIME_PORTS['3000'] = 'Open WebUI / AnythingLLM / Flowise'
$RUNTIME_PORTS['3001'] = 'AnythingLLM'
$RUNTIME_PORTS['7860'] = 'Gradio / text-generation-webui'
$RUNTIME_PORTS['7861'] = 'text-gen-webui API'
$RUNTIME_PORTS['5000'] = 'text-gen-webui / Flask'
$RUNTIME_PORTS['8888'] = 'Jupyter'
$RUNTIME_PORTS['4000'] = 'LiteLLM'
$RUNTIME_PORTS['1337'] = 'Jan'
$RUNTIME_PORTS['8081'] = 'llama.cpp alt'
$RUNTIME_PORTS['5001'] = 'KoboldCpp'
$RUNTIME_PORTS['9000'] = 'LocalAI / Whisper'
$RUNTIME_PORTS['6333'] = 'Qdrant'
$RUNTIME_PORTS['8001'] = 'Chroma'
$RUNTIME_PORTS['19530'] = 'Milvus'
$RUNTIME_PORTS['5678'] = 'n8n'
$RUNTIME_PORTS['3002'] = 'Dify'
$RUNTIME_PORTS['7777'] = 'Agent Zero'
$RUNTIME_PORTS['18789'] = 'OpenClaw'
$RUNTIME_PORTS['8765'] = 'misc agent'
$RUNTIME_PORTS['6274'] = 'MCP Inspector'
$RUNTIME_PORTS['6277'] = 'MCP Inspector proxy'
$RUNTIME_PORTS['3333'] = 'Letta'
$RUNTIME_PORTS['8283'] = 'Letta'
$GENERIC_PORTS = @(3000, 3001, 3002, 3333, 4000, 5000, 5001, 5678, 7777, 7860, 7861, 8000, 8001, 8080, 8081, 8283, 8765, 8888, 9000)
$OC_DEFAULT_PORTS = @(4096, 28894, 49374)
$TOKEN_STORES = New-Object System.Collections.ArrayList
[void]$TOKEN_STORES.Add(@('Claude Code', '.claude/.credentials.json'))
[void]$TOKEN_STORES.Add(@('Claude Code', '.claude/credentials.json'))
[void]$TOKEN_STORES.Add(@('Codex CLI', '.codex/auth.json'))
[void]$TOKEN_STORES.Add(@('Gemini CLI', '.gemini/oauth_creds.json'))
[void]$TOKEN_STORES.Add(@('Gemini CLI', '.gemini/.env'))
[void]$TOKEN_STORES.Add(@('GitHub CLI / Copilot', '.config/gh/hosts.yml'))
[void]$TOKEN_STORES.Add(@('Copilot CLI', '.copilot/auth.json'))
[void]$TOKEN_STORES.Add(@('Cursor', '.cursor/auth.json'))
[void]$TOKEN_STORES.Add(@('Continue', '.continue/auth.json'))
[void]$TOKEN_STORES.Add(@('Amp', '.config/amp/secrets.json'))
[void]$TOKEN_STORES.Add(@('OpenCode', '.local/share/opencode/auth.json'))
[void]$TOKEN_STORES.Add(@('OpenCode MCP OAuth', '.local/share/opencode/mcp-auth.json'))
[void]$TOKEN_STORES.Add(@('OpenCode servis', '.config/opencode/service.json'))
[void]$TOKEN_STORES.Add(@('Ollama (SSH key)', '.ollama/id_ed25519'))
[void]$TOKEN_STORES.Add(@('Hugging Face', '.cache/huggingface/token'))
[void]$TOKEN_STORES.Add(@('Hugging Face', '.huggingface/token'))
[void]$TOKEN_STORES.Add(@('OpenAI (legacy)', '.openai/api_key'))
[void]$TOKEN_STORES.Add(@('Anthropic (legacy)', '.anthropic/api_key'))
[void]$TOKEN_STORES.Add(@('Aider', '.aider.conf.yml'))
[void]$TOKEN_STORES.Add(@('llm (simonw)', '.config/io.datasette.llm/keys.json'))
[void]$TOKEN_STORES.Add(@('Fabric', '.config/fabric/.env'))
[void]$TOKEN_STORES.Add(@('sgpt', '.config/shell_gpt/.sgptrc'))
[void]$TOKEN_STORES.Add(@('AWS', '.aws/credentials'))
[void]$TOKEN_STORES.Add(@('netrc', '.netrc'))
[void]$TOKEN_STORES.Add(@('git-credentials', '.git-credentials'))
[void]$TOKEN_STORES.Add(@('Goose', '.config/goose/secrets.yaml'))
[void]$TOKEN_STORES.Add(@('LM Studio', '.lmstudio/.internal/http-server-config.json'))
[void]$TOKEN_STORES.Add(@('Jan', 'jan/settings'))
[void]$TOKEN_STORES.Add(@('Windsurf', '.codeium/config.json'))
[void]$TOKEN_STORES.Add(@('Kiro', '.kiro/credentials.json'))
[void]$TOKEN_STORES.Add(@('Amazon Q', '.aws/sso/cache'))
[void]$TOKEN_STORES.Add(@('Zed', '.config/zed/settings.json'))
[void]$TOKEN_STORES.Add(@('Warp', '.warp/auth.json'))
[void]$TOKEN_STORES.Add(@('OpenClaw', '.openclaw/credentials.json'))
$TRANSCRIPT_DIRS = New-Object System.Collections.ArrayList
[void]$TRANSCRIPT_DIRS.Add(@('Claude Code transcripts', '.claude/projects', @('.jsonl')))
[void]$TRANSCRIPT_DIRS.Add(@('Claude Code history', '.claude/history.jsonl', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Claude Code todos', '.claude/todos', @('.json')))
[void]$TRANSCRIPT_DIRS.Add(@('Claude Code shell snapshots', '.claude/shell-snapshots', @('.sh')))
[void]$TRANSCRIPT_DIRS.Add(@('Claude Code file history', '.claude/file-history', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Claude Desktop local storage', '.config/Claude/Local Storage', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Codex sessions', '.codex/sessions', @('.jsonl')))
[void]$TRANSCRIPT_DIRS.Add(@('Codex history', '.codex/history.jsonl', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Codex logs', '.codex/log', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Gemini CLI tmp/chats', '.gemini/tmp', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Gemini CLI history', '.gemini/history', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Continue sessions', '.continue/sessions', @('.json')))
[void]$TRANSCRIPT_DIRS.Add(@('Continue index', '.continue/index', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Aider history', '.aider.chat.history.md', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Aider input history', '.aider.input.history', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Ollama history', '.ollama/history', $null))
[void]$TRANSCRIPT_DIRS.Add(@('LM Studio conversations', '.lmstudio/conversations', @('.json')))
[void]$TRANSCRIPT_DIRS.Add(@('llm (simonw) logs', '.config/io.datasette.llm/logs.db', $null))
[void]$TRANSCRIPT_DIRS.Add(@('sgpt cache', '.cache/shell_gpt', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Open Interpreter conversations', '.config/open-interpreter/conversations', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Goose sessions', '.local/share/goose/sessions', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Goose sessions (config)', '.config/goose/sessions', $null))
[void]$TRANSCRIPT_DIRS.Add(@('OpenCode storage', '.local/share/opencode/storage', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Amp threads', '.local/share/amp/threads', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Copilot CLI history', '.copilot/history-session-state', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Copilot CLI logs', '.copilot/logs', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Cursor projects', '.cursor/projects', $null))
[void]$TRANSCRIPT_DIRS.Add(@('OpenClaw memory', '.openclaw', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Jan threads', 'jan/threads', $null))
[void]$TRANSCRIPT_DIRS.Add(@('Warp AI', '.warp/ai', $null))
$APP_STORAGE_WIN = New-Object System.Collections.ArrayList
[void]$APP_STORAGE_WIN.Add(@('ChatGPT Desktop', 'AppData/Local/Packages/OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0/LocalCache'))
[void]$APP_STORAGE_WIN.Add(@('Claude Desktop', 'AppData/Roaming/Claude'))
[void]$APP_STORAGE_WIN.Add(@('Cursor state', 'AppData/Roaming/Cursor/User/globalStorage'))
[void]$APP_STORAGE_WIN.Add(@('Cursor workspaceStorage', 'AppData/Roaming/Cursor/User/workspaceStorage'))
[void]$APP_STORAGE_WIN.Add(@('VS Code chat sessions', 'AppData/Roaming/Code/User/workspaceStorage'))
[void]$APP_STORAGE_WIN.Add(@('Windsurf state', 'AppData/Roaming/Windsurf/User/globalStorage'))
[void]$APP_STORAGE_WIN.Add(@('Cline tasks', 'AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks'))
[void]$APP_STORAGE_WIN.Add(@('Roo tasks', 'AppData/Roaming/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks'))
[void]$APP_STORAGE_WIN.Add(@('Copilot app', 'AppData/Local/Packages/Microsoft.Copilot_8wekyb3d8bbwe'))
[void]$APP_STORAGE_WIN.Add(@('Recall', 'AppData/Local/CoreAIPlatform.00/UKP'))
[void]$APP_STORAGE_WIN.Add(@('Perplexity', 'AppData/Roaming/Perplexity'))
[void]$APP_STORAGE_WIN.Add(@('Comet', 'AppData/Local/Perplexity/Comet/User Data'))
[void]$APP_STORAGE_WIN.Add(@('Jan', 'AppData/Roaming/Jan/data/threads'))
[void]$APP_STORAGE_WIN.Add(@('Msty', 'AppData/Roaming/Msty'))
[void]$APP_STORAGE_WIN.Add(@('Granola', 'AppData/Roaming/Granola'))
$APP_STORAGE_LINUX = New-Object System.Collections.ArrayList
[void]$APP_STORAGE_LINUX.Add(@('Claude Desktop', '.config/Claude'))
[void]$APP_STORAGE_LINUX.Add(@('Cursor state', '.config/Cursor/User/globalStorage'))
[void]$APP_STORAGE_LINUX.Add(@('Cursor workspaceStorage', '.config/Cursor/User/workspaceStorage'))
[void]$APP_STORAGE_LINUX.Add(@('VS Code chat sessions', '.config/Code/User/workspaceStorage'))
[void]$APP_STORAGE_LINUX.Add(@('Windsurf state', '.config/Windsurf/User/globalStorage'))
[void]$APP_STORAGE_LINUX.Add(@('Cline tasks', '.config/Code/User/globalStorage/saoudrizwan.claude-dev/tasks'))
[void]$APP_STORAGE_LINUX.Add(@('Roo tasks', '.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks'))
[void]$APP_STORAGE_LINUX.Add(@('Jan', '.config/Jan/data/threads'))
[void]$APP_STORAGE_LINUX.Add(@('Msty', '.config/Msty'))
$PROJECT_CONFIG_NAMES = New-Object System.Collections.ArrayList
[void]$PROJECT_CONFIG_NAMES.Add(@('opencode.json', 'opencode', 'OpenCode (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('opencode.jsonc', 'opencode', 'OpenCode (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.opencode/opencode.json', 'opencode', 'OpenCode (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.opencode/opencode.jsonc', 'opencode', 'OpenCode (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.mcp.json', 'json', 'Claude Code (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.cursor/mcp.json', 'json', 'Cursor (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.vscode/mcp.json', 'vscode', 'VS Code (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.claude/settings.json', 'json', 'Claude Code (proje settings)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.claude/settings.local.json', 'json', 'Claude Code (proje settings local)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.windsurf/mcp.json', 'json', 'Windsurf (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.gemini/settings.json', 'json', 'Gemini CLI (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.codex/config.toml', 'codex', 'Codex CLI (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.roo/mcp.json', 'json', 'Roo Code (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.kiro/settings/mcp.json', 'json', 'Kiro (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('.amazonq/mcp.json', 'json', 'Amazon Q (proje)'))
[void]$PROJECT_CONFIG_NAMES.Add(@('mcp.json', 'json', 'Generic mcp.json'))
[void]$PROJECT_CONFIG_NAMES.Add(@('mcp_config.json', 'json', 'Generic mcp_config.json'))
$DESKTOP_APPS_WIN = @('Claude', 'AnthropicClaude', 'ChatGPT', 'cursor', 'Windsurf', 'Ollama', 'LM-Studio', 'LM Studio', 'Jan', 'GPT4All', 'Msty', 'Perplexity', 'Comet', 'Microsoft VS Code', 'Kiro', 'Trae', 'Void', 'Antigravity', 'AnythingLLM', 'Cherry Studio', 'ChatWise', 'Warp', 'Zed', 'Granola', 'Krisp', 'Screenpipe', 'Highlight', 'Cluely', 'Jan AI')
$ENDPOINT_VARS = @('ANTHROPIC_BASE_URL', 'ANTHROPIC_BEDROCK_BASE_URL', 'ANTHROPIC_VERTEX_BASE_URL', 'OPENAI_BASE_URL', 'OPENAI_API_BASE', 'AZURE_OPENAI_ENDPOINT', 'GOOGLE_GEMINI_BASE_URL', 'GEMINI_API_BASE_URL', 'OLLAMA_HOST', 'LITELLM_PROXY_API_BASE', 'CODEX_BASE_URL', 'CLAUDE_CODE_USE_BEDROCK', 'CLAUDE_CODE_USE_VERTEX', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_CUSTOM_HEADERS', 'HTTPS_PROXY', 'HTTP_PROXY')
$PERSONAL_DOMAINS = @('gmail.com', 'googlemail.com', 'hotmail.com', 'icloud.com', 'live.com', 'mail.ru', 'me.com', 'outlook.com', 'proton.me', 'protonmail.com', 'yahoo.com', 'yandex.com')
$RULES_NAMES = @('CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'AGENT.md', 'GEMINI.md', 'CODEX.md', '.cursorrules', '.windsurfrules', '.clinerules', '.roorules', '.kilocoderules', '.goosehints', '.aider.conf.yml', 'copilot-instructions.md', 'QWEN.md', 'CONVENTIONS.md', '.replit', 'llms.txt', '.amazonq', '.continuerules')
$RULES_GLOBS = @('.cursor/rules/*.mdc', '.cursor/rules/*.md', '.github/copilot-instructions.md', '.github/instructions/*.md', '.github/agents/*.md', '.claude/agents/*.md', '.claude/commands/*.md', '.claude/skills/*/SKILL.md', '.windsurf/rules/*.md', '.clinerules/*.md', '.roo/rules/*.md', '.kiro/steering/*.md', '.gemini/*.md', '.codex/AGENTS.md', '.agents/skills/*/SKILL.md')
$SKIP_DIRS = @('$RECYCLE.BIN', '.Trash', '.cache', '.cargo', '.git', '.npm', '.rustup', '.venv', 'AppData', 'Library', '__pycache__', 'build', 'dist', 'node_modules', 'site-packages', 'venv')
$SHELL_RC = @('.bashrc', '.bash_profile', '.profile', '.zshrc', '.zprofile', '.zshenv', '.config/fish/config.fish', '.envrc', '.env', 'Documents/PowerShell/Microsoft.PowerShell_profile.ps1', 'Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1', '.config/powershell/Microsoft.PowerShell_profile.ps1', '.config/environment.d/*.conf')
$OC_ENV_INTEREST = @('OPENCODE_CONFIG', 'OPENCODE_CONFIG_DIR', 'OPENCODE_CONFIG_CONTENT', 'OPENCODE_TUI_CONFIG', 'OPENCODE_PERMISSION', 'OPENCODE_AUTO_SHARE', 'OPENCODE_SERVER_PASSWORD', 'OPENCODE_SERVER_USERNAME', 'OPENCODE_PASSWORD', 'OPENCODE_DB', 'OPENCODE_MODELS_URL', 'OPENCODE_MODEL', 'OPENCODE_DISABLE_AUTOUPDATE', 'OPENCODE_DISABLE_DEFAULT_PLUGINS', 'OPENCODE_DISABLE_CLAUDE_CODE', 'OPENCODE_ENABLE_EXA', 'OPENTUNNEL_API', 'OTEL_EXPORTER_OTLP_ENDPOINT')
$OC_WIDE_RES = @('$HOME', '$HOME/*', '$HOME/**', '*', '**', '/', '/*', '/**', 'C:/*', 'C:/**', 'C:\*', 'C:\**', '~', '~/*', '~/**')
$HIGH_PERMS = @('<all_urls>', 'clipboardRead', 'cookies', 'debugger', 'declarativeNetRequest', 'desktopCapture', 'downloads', 'history', 'nativeMessaging', 'proxy', 'scripting', 'tabCapture', 'tabs', 'webRequest', 'webRequestBlocking')
$MODEL_EXTS_SAFE = @('.gguf', '.safetensors', '.onnx', '.mlmodel', '.mlpackage', '.tflite')
$MODEL_EXTS_PICKLE = @('.pt', '.pth', '.pkl', '.pickle', '.ckpt', '.bin', '.h5')
$OC_CODE_EXTS = @('.js', '.ts', '.mjs', '.cjs', '.mts', '.jsx', '.tsx')
$SKILL_SCRIPT_EXTS = @('.py', '.sh', '.bash', '.zsh', '.fish', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.psm1', '.bat', '.cmd', '.rb', '.pl', '.php', '.lua', '.vbs', '.wsf', '.applescript', '.scpt')
$SKILL_BINARY_EXTS = @('.exe', '.dll', '.so', '.dylib', '.node', '.jar', '.msi', '.pkg', '.dmg', '.scr', '.com', '.wasm', '.pyc')
$SKILL_DOC_EXTS = @('.md', '.txt', '.json', '.yaml', '.yml', '.csv', '.xml', '.html', '.toml', '.rst')
$SKILL_IGNORE_FILES = @('.DS_Store', 'Thumbs.db', 'desktop.ini')
$SKILL_IGNORE_DIRS = @('.git', '__pycache__')
$HASH_KEYS = @('sha256', 'sha256_normalized', 'digest', 'digest_normalized', 'approved_digest', 'value_hash')
$AUTH_SCHEME_WORDS = @('', 'api-key', 'apikey', 'basic', 'bearer', 'key', 'token')
$MCP_LOCS_WIN = New-Object System.Collections.ArrayList
[void]$MCP_LOCS_WIN.Add(@('Claude Desktop', 'AppData/Roaming/Claude/claude_desktop_config.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Claude Desktop Extensions', 'AppData/Roaming/Claude/Claude Extensions/*/manifest.json', 'mcpb'))
[void]$MCP_LOCS_WIN.Add(@('Claude Desktop Extensions (settings)', 'AppData/Roaming/Claude/Claude Extensions Settings/*.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('VS Code (user mcp.json)', 'AppData/Roaming/Code/User/mcp.json', 'vscode'))
[void]$MCP_LOCS_WIN.Add(@('VS Code (settings.json)', 'AppData/Roaming/Code/User/settings.json', 'vscode-settings'))
[void]$MCP_LOCS_WIN.Add(@('VS Code Insiders (mcp.json)', 'AppData/Roaming/Code - Insiders/User/mcp.json', 'vscode'))
[void]$MCP_LOCS_WIN.Add(@('Cline', 'AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Roo Code', 'AppData/Roaming/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Kilo Code', 'AppData/Roaming/Code/User/globalStorage/kilocode.kilo-code/settings/mcp_settings.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Cursor (global)', '.cursor/mcp.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Windsurf', '.codeium/windsurf/mcp_config.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Zed', 'AppData/Roaming/Zed/settings.json', 'zed'))
[void]$MCP_LOCS_WIN.Add(@('Continue', '.continue/config.json', 'continue'))
[void]$MCP_LOCS_WIN.Add(@('Continue (yaml)', '.continue/config.yaml', 'yaml'))
[void]$MCP_LOCS_WIN.Add(@('Codex CLI', '.codex/config.toml', 'codex'))
[void]$MCP_LOCS_WIN.Add(@('Gemini CLI', '.gemini/settings.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('LM Studio', '.lmstudio/mcp.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Amazon Q', '.aws/amazonq/mcp.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Goose', 'AppData/Roaming/Block/goose/config/config.yaml', 'yaml'))
[void]$MCP_LOCS_WIN.Add(@('Warp', 'AppData/Local/warp/Warp/data/mcp.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('JetBrains (AI Assistant)', 'AppData/Roaming/JetBrains/*/options/mcp*.xml', 'raw'))
[void]$MCP_LOCS_WIN.Add(@('Claude Code (global)', '.claude.json', 'claude-code'))
[void]$MCP_LOCS_WIN.Add(@('Claude Code (settings)', '.claude/settings.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Claude Code (settings local)', '.claude/settings.local.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Copilot CLI', '.copilot/mcp-config.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('OpenCode', '.config/opencode/opencode.json', 'opencode'))
[void]$MCP_LOCS_WIN.Add(@('OpenCode', '.config/opencode/opencode.jsonc', 'opencode'))
[void]$MCP_LOCS_WIN.Add(@('OpenCode', '.config/opencode/config.json', 'opencode'))
[void]$MCP_LOCS_WIN.Add(@('OpenCode (eski)', '.local/share/opencode/opencode.jsonc', 'opencode'))
[void]$MCP_LOCS_WIN.Add(@('5ire', 'AppData/Roaming/5ire/mcp.json', 'json'))
[void]$MCP_LOCS_WIN.Add(@('Witsy', 'AppData/Roaming/Witsy/settings.json', 'raw'))
[void]$MCP_LOCS_WIN.Add(@('ChatGPT Desktop', 'AppData/Local/Packages/OpenAI.ChatGPT*/LocalState/*mcp*', 'raw'))
$MCP_LOCS_UNIX = New-Object System.Collections.ArrayList
[void]$MCP_LOCS_UNIX.Add(@('Claude Desktop', '.config/Claude/claude_desktop_config.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Claude Desktop Extensions', '.config/Claude/Claude Extensions/*/manifest.json', 'mcpb'))
[void]$MCP_LOCS_UNIX.Add(@('VS Code (user mcp.json)', '.config/Code/User/mcp.json', 'vscode'))
[void]$MCP_LOCS_UNIX.Add(@('VS Code (settings.json)', '.config/Code/User/settings.json', 'vscode-settings'))
[void]$MCP_LOCS_UNIX.Add(@('VS Code Insiders (mcp.json)', '.config/Code - Insiders/User/mcp.json', 'vscode'))
[void]$MCP_LOCS_UNIX.Add(@('Cline', '.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Roo Code', '.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Kilo Code', '.config/Code/User/globalStorage/kilocode.kilo-code/settings/mcp_settings.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Zed', '.config/zed/settings.json', 'zed'))
[void]$MCP_LOCS_UNIX.Add(@('Goose', '.config/goose/config.yaml', 'yaml'))
[void]$MCP_LOCS_UNIX.Add(@('Warp', '.warp/mcp.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('JetBrains (AI Assistant)', '.config/JetBrains/*/options/mcp*.xml', 'raw'))
[void]$MCP_LOCS_UNIX.Add(@('5ire', '.config/5ire/mcp.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Cursor (global)', '.cursor/mcp.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Windsurf', '.codeium/windsurf/mcp_config.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Continue', '.continue/config.json', 'continue'))
[void]$MCP_LOCS_UNIX.Add(@('Continue (yaml)', '.continue/config.yaml', 'yaml'))
[void]$MCP_LOCS_UNIX.Add(@('Codex CLI', '.codex/config.toml', 'codex'))
[void]$MCP_LOCS_UNIX.Add(@('Gemini CLI', '.gemini/settings.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('LM Studio', '.lmstudio/mcp.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Amazon Q', '.aws/amazonq/mcp.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Claude Code (global)', '.claude.json', 'claude-code'))
[void]$MCP_LOCS_UNIX.Add(@('Claude Code (settings)', '.claude/settings.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Claude Code (settings local)', '.claude/settings.local.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Copilot CLI', '.copilot/mcp-config.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('OpenCode', '.config/opencode/opencode.json', 'opencode'))
[void]$MCP_LOCS_UNIX.Add(@('OpenCode', '.config/opencode/opencode.jsonc', 'opencode'))
[void]$MCP_LOCS_UNIX.Add(@('OpenCode', '.config/opencode/config.json', 'opencode'))
[void]$MCP_LOCS_UNIX.Add(@('OpenCode (eski)', '.local/share/opencode/opencode.jsonc', 'opencode'))
[void]$MCP_LOCS_UNIX.Add(@('Aider', '.aider.conf.yml', 'yaml'))
[void]$MCP_LOCS_UNIX.Add(@('mcp-cli / generic', '.mcp.json', 'json'))
[void]$MCP_LOCS_UNIX.Add(@('Claude Code (~/.mcp.json)', '.mcp.json', 'json'))
$SKILL_BINARY_MAGIC = @('7F-45-4C-46', 'FE-ED-FA-CE', 'FE-ED-FA-CF', 'CF-FA-ED-FE', 'CE-FA-ED-FE', 'CA-FE-BA-BE')
$SKILL_MAX_FILES = 2000
# ---- URETILMIS VERI SONU ----


# =========================================================================== #
# Yardimcilar
# =========================================================================== #
function Log([string]$msg) {
    if (-not $Quiet) { [Console]::Error.WriteLine($msg) }
}

function NewList { return ,(New-Object System.Collections.ArrayList) }

function JP([string]$base) {
    # Yol birlestirme; parcalar '/' ile ayrilmis goreli yollar olabilir.
    $p = $base
    foreach ($a in $args) {
        foreach ($s in ([string]$a).Split('/')) {
            if ($s -ne '') { $p = [System.IO.Path]::Combine($p, $s) }
        }
    }
    return $p
}

function IsFile([string]$p) { if (-not $p) { return $false } return [System.IO.File]::Exists($p) }
function IsDir([string]$p) { if (-not $p) { return $false } return [System.IO.Directory]::Exists($p) }
function BaseName([string]$p) { return [System.IO.Path]::GetFileName($p.TrimEnd('\', '/')) }
function DirName([string]$p) { return [System.IO.Path]::GetDirectoryName($p) }

function IsD($x) { return ($x -is [System.Collections.IDictionary]) }
function IsL($x) { return (($null -ne $x) -and ($x -isnot [string]) -and ($x -isnot [System.Collections.IDictionary]) -and ($x -is [System.Collections.IEnumerable])) }
function Has($d, [string]$k) { return (($d -is [System.Collections.IDictionary]) -and $d.Contains($k)) }
function G($d, [string]$k) {
    # dict.get(k): anahtar yoksa ya da $d sozluk degilse $null
    if (($d -is [System.Collections.IDictionary]) -and $d.Contains($k)) { return ,$d[$k] }
    return $null
}
function AsL($x) {
    # Her zaman ArrayList: $null -> bos, liste -> elemanlari, tekil deger -> tek elemanli
    $o = New-Object System.Collections.ArrayList
    if ($null -eq $x) { return ,$o }
    if (($x -is [string]) -or ($x -is [System.Collections.IDictionary]) -or ($x -isnot [System.Collections.IEnumerable])) { [void]$o.Add($x); return ,$o }
    if ($x -is [System.Collections.ArrayList]) { return ,$x }
    foreach ($i in $x) { [void]$o.Add($i) }
    return ,$o
}
function GLst($d, [string]$k) {
    # dict.get(k) or [] ; liste degilse bos liste
    $v = G $d $k
    if (IsL $v) { return ,(AsL $v) }
    return ,(New-Object System.Collections.ArrayList)
}
function GD($d, [string]$k) {
    # dict.get(k) or {} ; sozluk degilse bos sozluk
    $v = G $d $k
    if ($v -is [System.Collections.IDictionary]) { return $v }
    return (New-Object System.Collections.Specialized.OrderedDictionary)
}
function DCount($d) {
    # Sozluk eleman sayisi. ($d.Count / $d.Keys yazilmaz: PowerShell'de ayni adli bir anahtar varsa ozelligin yerine onun degeri doner)
    if ($d -is [System.Collections.IDictionary]) { return [int]$d.get_Count() }
    return 0
}
function Concat {
    # Verilen listeleri tek bir ArrayList'te birlestirir
    $o = New-Object System.Collections.ArrayList
    foreach ($l in $args) {
        if ($null -eq $l) { continue }
        if (($l -is [string]) -or ($l -is [System.Collections.IDictionary]) -or ($l -isnot [System.Collections.IEnumerable])) { [void]$o.Add($l); continue }
        foreach ($x in $l) { [void]$o.Add($x) }
    }
    return ,$o
}
function Or2($a, $b) { if (Truthy $a) { return ,$a } return ,$b }
function DropLastError {
    # Yakalanan ayristirma hatalari dosya iceriginden parca tasiyabilir; hata gunlugune dusmesin
    try { if ($global:Error.Count -gt 0) { $global:Error.RemoveAt(0) } } catch { }
}
function Truthy($v) {
    # Python dogruluk degeri
    if ($null -eq $v) { return $false }
    if ($v -is [bool]) { return $v }
    if ($v -is [string]) { return ($v.Length -gt 0) }
    if ($v -is [System.Collections.IDictionary]) { return ($v.get_Count() -gt 0) }
    if ($v -is [System.Collections.ICollection]) { return ($v.Count -gt 0) }
    if (($v -is [int]) -or ($v -is [long]) -or ($v -is [double]) -or ($v -is [decimal])) { return ($v -ne 0) }
    return $true
}
function Cut($s, [int]$n) {
    if ($null -eq $s) { return '' }
    $t = [string]$s
    if ($t.Length -gt $n) { return $t.Substring(0, $n) }
    return $t
}
function Take($list, [int]$n) {
    $o = New-Object System.Collections.ArrayList
    $i = 0
    if ($null -ne $list) { foreach ($x in $list) { if ($i -ge $n) { break }; [void]$o.Add($x); $i++ } }
    return ,$o
}
function SortedL($list) {
    $a = New-Object 'System.Collections.Generic.List[string]'
    if ($null -ne $list) { foreach ($x in $list) { $a.Add([string]$x) } }
    $a.Sort([System.StringComparer]::Ordinal)
    $o = New-Object System.Collections.ArrayList
    foreach ($x in $a) { [void]$o.Add($x) }
    return ,$o
}
function UniqueSorted($list) {
    $h = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($null -ne $list) { foreach ($x in $list) { [void]$h.Add([string]$x) } }
    return ,(SortedL $h)
}
function KeysOf($d) {
    $o = New-Object System.Collections.ArrayList
    if ($d -is [System.Collections.IDictionary]) { foreach ($k in @($d.get_Keys())) { [void]$o.Add([string]$k) } }
    return ,$o
}
function InList($list, $v) {
    if ($null -eq $list) { return $false }
    foreach ($x in $list) { if ([string]::Equals([string]$x, [string]$v, [System.StringComparison]::Ordinal)) { return $true } }
    return $false
}
function LowerS($s) { return ([string]$s).ToLowerInvariant() }

# ---- Python bicimli metin (kanit metinleri iki betikte ayni gorunsun) ----
function PyR($o) {
    if ($null -eq $o) { return 'None' }
    if ($o -is [bool]) { if ($o) { return 'True' } return 'False' }
    if ($o -is [string]) {
        if ($o.Contains("'") -and (-not $o.Contains('"'))) { return '"' + $o + '"' }
        return "'" + $o.Replace('\', '\\').Replace("'", "\'") + "'"
    }
    if ($o -is [System.Collections.IDictionary]) {
        $p = New-Object System.Collections.ArrayList
        foreach ($k in @($o.get_Keys())) { [void]$p.Add((PyR ([string]$k)) + ': ' + (PyR $o[$k])) }
        return '{' + ($p -join ', ') + '}'
    }
    if ($o -is [System.Collections.IEnumerable]) {
        $p = New-Object System.Collections.ArrayList
        foreach ($x in $o) { [void]$p.Add((PyR $x)) }
        return '[' + ($p -join ', ') + ']'
    }
    return [System.Convert]::ToString($o, [System.Globalization.CultureInfo]::InvariantCulture)
}
function PyS($o) { if ($o -is [string]) { return $o } return (PyR $o) }

# ---- Regex (kulturden bagimsiz, onbellekli) ----
$script:RxCache = New-Object 'System.Collections.Generic.Dictionary[string,System.Text.RegularExpressions.Regex]'
function Rx([string]$p) {
    if (-not $script:RxCache.ContainsKey($p)) {
        $script:RxCache[$p] = New-Object System.Text.RegularExpressions.Regex($p, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
    }
    return $script:RxCache[$p]
}
function RxIs($s, [string]$p) { return (Rx $p).IsMatch([string]$s) }
function RxM($s, [string]$p) { return (Rx $p).Match([string]$s) }
function RxAll($s, [string]$p) { return ,((Rx $p).Matches([string]$s)) }

# ---- Maskeleme / ozet ----
function Mask($v, [int]$keep = 4) {
    if ($null -eq $v) { return '' }
    $s = [string]$v
    if ($s.Length -le ($keep * 2)) { return ('*' * $s.Length) }
    return $s.Substring(0, $keep) + ('*' * [Math]::Min($s.Length - $keep * 2, 16)) + $s.Substring($s.Length - $keep)
}
function Sha256Hex($s) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $b = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes([string]$s)) } finally { $sha.Dispose() }
    return ([System.BitConverter]::ToString($b)).Replace('-', '').ToLowerInvariant()
}
function ShaShort($s) { return (Sha256Hex $s).Substring(0, 16) }
function BytesSha256($bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $b = $sha.ComputeHash([byte[]]$bytes) } finally { $sha.Dispose() }
    return ([System.BitConverter]::ToString($b)).Replace('-', '').ToLowerInvariant()
}
function FileSha256([string]$path) {
    # Dosyanin ham baytlari uzerinden tam SHA-256 (Get-FileHash / sha256sum ile ayni deger); okunamazsa $null
    try {
        $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try { $b = $sha.ComputeHash($fs) } finally { $sha.Dispose() }
        } finally { $fs.Close() }
        return ([System.BitConverter]::ToString($b)).Replace('-', '').ToLowerInvariant()
    } catch { return $null }
}
function IsLinkDir([string]$p) {
    # Sembolik baglanti / junction mi? (Gezintide dongu olmasin diye bunlara girilmez.)
    # OneDrive 'istege bagli dosyalar' klasorleri de reparse point'tir ama baglanti degildir; onlar normal klasor sayilir.
    try {
        if (((([System.IO.File]::GetAttributes($p)) -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)) { return $false }
        $it = Get-Item -LiteralPath $p -Force -ErrorAction Stop
        return [bool]$it.LinkType
    } catch { return $true }
}

$script:EvMask0 = [System.Text.RegularExpressions.MatchEvaluator] { param($m) Mask $m.Value }
$script:EvMaskG2 = [System.Text.RegularExpressions.MatchEvaluator] { param($m) $m.Groups[1].Value + (Mask $m.Groups[2].Value) }
$script:EvMaskG3 = [System.Text.RegularExpressions.MatchEvaluator] { param($m) $m.Groups[1].Value + (Mask $m.Groups[3].Value) }

function IsGenericPattern([string]$label) { return $label.StartsWith('Generic') }

function RedactText($t) {
    # Bilinen formatli secret'lari metin icinde maskele
    if (($t -isnot [string]) -or ($t.Length -lt 12)) { return $t }
    $o = (Rx '(://[^/\s:@]+:)([^/\s:@]+)@').Replace($t, '$1****@')
    $o = (Rx '(?i)([?&](?:token|key|api[_-]?key|auth|access_token|sig|secret|password)=)([^&#\s"'']+)').Replace($o, $script:EvMaskG2)
    foreach ($sp in $SECRET_PATTERNS) {
        if ((IsGenericPattern $sp[0]) -or ($sp[0] -eq 'Basic auth in URL') -or ($sp[0] -eq 'DB connection string')) { continue }
        $o = (Rx $sp[1]).Replace($o, $script:EvMask0)
    }
    return $o
}
function RedactCmdline([string]$cmd) {
    $o = (Rx '(?i)(--?[a-z_\-]*(token|key|secret|pass|auth)[a-z_\-]*[= ])([^\s]+)').Replace($cmd, $script:EvMaskG3)
    foreach ($sp in $SECRET_PATTERNS) {
        if (IsGenericPattern $sp[0]) { continue }
        $o = (Rx $sp[1]).Replace($o, $script:EvMask0)
    }
    return $o
}

# ---- Dosya okuma / JSON / TOML ----
function SafeRead([string]$p, [int]$max = 5000000) {
    try {
        $fs = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $len = [int][Math]::Min([int64]$fs.Length, [int64]$max)
            $buf = New-Object byte[] $len
            $n = 0
            while ($n -lt $len) { $r = $fs.Read($buf, $n, $len - $n); if ($r -le 0) { break }; $n += $r }
            $t = [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
            if (($t.Length -gt 0) -and ($t[0] -eq [char]0xFEFF)) { $t = $t.Substring(1) }
            return $t
        } finally { $fs.Close() }
    } catch { return $null }
}
function ReadTail([string]$p, [int]$max) {
    try {
        $fs = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $start = [Math]::Max([int64]0, [int64]$fs.Length - [int64]$max)
            [void]$fs.Seek($start, [System.IO.SeekOrigin]::Begin)
            $len = [int]([int64]$fs.Length - $start)
            $buf = New-Object byte[] $len
            $n = 0
            while ($n -lt $len) { $r = $fs.Read($buf, $n, $len - $n); if ($r -le 0) { break }; $n += $r }
            return [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
        } finally { $fs.Close() }
    } catch { return $null }
}

function ChunkOpen([string]$p) {
    # Buyuk / ikili dosyalari (sqlite vb.) parca parca metin olarak okumak icin
    try {
        $fs = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        return @{ fs = $fs; carry = ''; carryLen = 0; read = [int64]0 }
    } catch { return $null }
}
function ChunkNext($r, [int64]$maxTotal = 0, [int]$chunk = 8388608) {
    # Sonraki parca (oncekinin son 2048 karakteri basa eklenir; $r.carryLen o kismin uzunlugu). Bitince $null.
    if (($null -eq $r) -or ($null -eq $r.fs)) { return $null }
    if (($maxTotal -gt 0) -and ($r.read -ge $maxTotal)) { $r.fs.Close(); $r.fs = $null; return $null }
    $buf = New-Object byte[] $chunk
    $n = 0
    try { $n = $r.fs.Read($buf, 0, $chunk) } catch { $n = 0 }
    if ($n -le 0) { $r.fs.Close(); $r.fs = $null; return $null }
    $r.read = $r.read + $n
    $t = $r.carry + [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
    $r.carryLen = $r.carry.Length
    if ($t.Length -gt 2048) { $r.carry = $t.Substring($t.Length - 2048) } else { $r.carry = $t }
    return $t
}
function ChunkClose($r) { try { if (($null -ne $r) -and ($null -ne $r.fs)) { $r.fs.Close(); $r.fs = $null } } catch { } }

function Norm($o) {
    # Ayristirici ciktisini tek tipe indir: sozluk -> OrderedDictionary (buyuk/kucuk harf duyarli), liste -> ArrayList
    if ($null -eq $o) { return $null }
    if ($o -is [string]) { return $o }
    if ($o -is [datetime]) { return $o.ToString('o') }
    if ($o -is [System.Collections.IDictionary]) {
        $d = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($k in @($o.get_Keys())) { $d[[string]$k] = (Norm $o[$k]) }
        return $d
    }
    if ($o -is [System.Collections.IEnumerable]) {
        $l = New-Object System.Collections.ArrayList
        foreach ($x in $o) { [void]$l.Add((Norm $x)) }
        return ,$l
    }
    return $o
}
function ParseJsonStrict([string]$text) {
    if ($script:IsCore) {
        return ,(ConvertFrom-Json -InputObject $text -AsHashtable -Depth 100 -NoEnumerate -ErrorAction Stop)
    }
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $ser.RecursionLimit = 256
    return ,$ser.DeserializeObject($text)
}
function ParseJson($text) {
    # JSONC (yorum) ve sondaki virgul toleransli; basarisizsa $null
    if (($null -eq $text) -or (([string]$text).Trim().Length -eq 0)) { return $null }
    $t = [string]$text
    $raw = $null
    $ok = $false
    try { $raw = ParseJsonStrict $t; $ok = $true } catch { $ok = $false; DropLastError }
    if (-not $ok) {
        try {
            $c = (Rx '("(?:\\.|[^"\\])*")|//[^\r\n]*|/\*[\s\S]*?\*/').Replace($t, '$1')
            $c = (Rx '("(?:\\.|[^"\\])*")|,(?=\s*[}\]])').Replace($c, '$1')
            $raw = ParseJsonStrict $c
            $ok = $true
        } catch { $ok = $false; DropLastError }
    }
    if (-not $ok) { return $null }
    $n = Norm $raw
    if ($n -is [System.Collections.ArrayList]) { return ,$n }
    return $n
}

function TomlStripComment([string]$line) {
    $q = ''
    for ($i = 0; $i -lt $line.Length; $i++) {
        $ch = [string]$line[$i]
        if ($q -ne '') { if ($ch -eq $q) { $q = '' } }
        elseif (($ch -eq '"') -or ($ch -eq "'")) { $q = $ch }
        elseif ($ch -eq '#') { return $line.Substring(0, $i) }
    }
    return $line
}
function TomlValue([string]$v) {
    $v = $v.Trim()
    if (($v.Length -ge 2) -and ($v[0] -eq $v[$v.Length - 1]) -and (($v[0] -eq '"') -or ($v[0] -eq "'"))) {
        $inner = $v.Substring(1, $v.Length - 2)
        if ($v[0] -eq '"') { return $inner.Replace('\"', '"').Replace('\\', '\') }
        return $inner
    }
    if ($v -ceq 'true') { return $true }
    if ($v -ceq 'false') { return $false }
    if ($v.StartsWith('[')) {
        $items = New-Object System.Collections.ArrayList
        $end = $v.LastIndexOf(']')
        if ($end -lt 1) { $end = $v.Length }
        $body = $v.Substring(1, $end - 1)
        $buf = New-Object System.Text.StringBuilder
        $dp = 0
        $q = ''
        foreach ($c in $body.ToCharArray()) {
            $ch = [string]$c
            if ($q -ne '') { [void]$buf.Append($ch); if ($ch -eq $q) { $q = '' } }
            elseif (($ch -eq '"') -or ($ch -eq "'")) { $q = $ch; [void]$buf.Append($ch) }
            elseif (($ch -eq '[') -or ($ch -eq '{')) { $dp++; [void]$buf.Append($ch) }
            elseif (($ch -eq ']') -or ($ch -eq '}')) { $dp--; [void]$buf.Append($ch) }
            elseif (($ch -eq ',') -and ($dp -eq 0)) { [void]$items.Add($buf.ToString()); [void]$buf.Clear() }
            else { [void]$buf.Append($ch) }
        }
        [void]$items.Add($buf.ToString())
        $out = New-Object System.Collections.ArrayList
        foreach ($x in $items) { if (([string]$x).Trim().Length -gt 0) { [void]$out.Add((TomlValue ([string]$x))) } }
        return ,$out
    }
    if ($v.StartsWith('{')) {
        $d = New-Object System.Collections.Specialized.OrderedDictionary
        $end = $v.LastIndexOf('}')
        if ($end -lt 1) { $end = $v.Length }
        foreach ($m in (RxAll $v.Substring(1, $end - 1) '([A-Za-z0-9_\-."'']+)\s*=\s*("[^"]*"|''[^'']*''|\[[^\]]*\]|[^,}]+)')) {
            $d[$m.Groups[1].Value.Trim().Trim('"', "'")] = (TomlValue $m.Groups[2].Value)
        }
        return $d
    }
    $num = 0L
    if ([long]::TryParse($v.Replace('_', ''), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) { return $num }
    $dbl = 0.0
    if ([double]::TryParse($v, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dbl)) { return $dbl }
    return $v
}
function TomlPath([string]$expr) {
    $o = New-Object System.Collections.ArrayList
    foreach ($m in (RxAll $expr.Trim() '\s*("[^"]*"|''[^'']*''|[^.\s]+)\s*(?:\.|$)')) { [void]$o.Add($m.Groups[1].Value.Trim('"', "'")) }
    return ,$o
}
function TomlChild($node, [string]$k) {
    if (-not $node.Contains($k)) { $node[$k] = (New-Object System.Collections.Specialized.OrderedDictionary) }
    $c = $node[$k]
    if ($c -is [System.Collections.IDictionary]) { return $c }
    return (New-Object System.Collections.Specialized.OrderedDictionary)
}
function ParseToml($text) {
    # Sade TOML okuyucu: tablolar, noktali anahtarlar, string/sayi/bool, diziler, satir ici tablolar (Codex config.toml icin yeterli)
    if ($null -eq $text) { return $null }
    try {
        $root = New-Object System.Collections.Specialized.OrderedDictionary
        $cur = $root
        $lines = ([string]$text) -split "\r?\n"
        $i = 0
        while ($i -lt $lines.Length) {
            $line = (TomlStripComment $lines[$i]).Trim()
            $i++
            if ($line.Length -eq 0) { continue }
            $m = RxM $line '^\[\[(.+)\]\]$'
            if ($m.Success) {
                $keys = TomlPath $m.Groups[1].Value
                $node = $root
                for ($j = 0; $j -lt ($keys.Count - 1); $j++) { $node = TomlChild $node ([string]$keys[$j]) }
                $last = [string]$keys[$keys.Count - 1]
                if (-not ($node[$last] -is [System.Collections.ArrayList])) { $node[$last] = (New-Object System.Collections.ArrayList) }
                $nd = New-Object System.Collections.Specialized.OrderedDictionary
                [void]$node[$last].Add($nd)
                $cur = $nd
                continue
            }
            $m = RxM $line '^\[(.+)\]$'
            if ($m.Success) {
                $cur = $root
                foreach ($k in (TomlPath $m.Groups[1].Value)) { $cur = TomlChild $cur ([string]$k) }
                continue
            }
            if (-not $line.Contains('=')) { continue }
            $m = RxM $line '^((?:"[^"]*"|''[^'']*''|[^=])+?)\s*=\s*(.*)$'
            if (-not $m.Success) { continue }
            $k = $m.Groups[1].Value
            $v = $m.Groups[2].Value
            $val = $null
            $q3 = ''
            if ($v.StartsWith('"""')) { $q3 = '"""' } elseif ($v.StartsWith("'''")) { $q3 = "'''" }
            if (($q3 -ne '') -and ($v.IndexOf($q3, 3) -lt 0)) {
                $sb = New-Object System.Text.StringBuilder
                [void]$sb.Append($v.Substring(3))
                while (($i -lt $lines.Length) -and ($lines[$i].IndexOf($q3) -lt 0)) { [void]$sb.Append("`n" + $lines[$i]); $i++ }
                if ($i -lt $lines.Length) { [void]$sb.Append("`n" + $lines[$i].Substring(0, $lines[$i].IndexOf($q3))); $i++ }
                $val = $sb.ToString()
            } else {
                while (((($v.ToCharArray() | Where-Object { $_ -eq '[' }) | Measure-Object).Count -gt (($v.ToCharArray() | Where-Object { $_ -eq ']' }) | Measure-Object).Count) -and ($i -lt $lines.Length)) {
                    $v = $v + ' ' + (TomlStripComment $lines[$i]).Trim()
                    $i++
                }
                $val = TomlValue $v
            }
            $keys = TomlPath $k
            if ($keys.Count -eq 0) { continue }
            $node = $cur
            for ($j = 0; $j -lt ($keys.Count - 1); $j++) { $node = TomlChild $node ([string]$keys[$j]) }
            $node[[string]$keys[$keys.Count - 1]] = $val
        }
        return $root
    } catch { return $null }
}

# ---- JSON yazici (PS 5.1 ConvertTo-Json'un derinlik / tekil dizi / kacis sorunlari olmadan) ----
$script:JEsc = [System.Text.RegularExpressions.MatchEvaluator] {
    param($m)
    $c = $m.Value
    if ($c -eq '"') { return '\"' }
    if ($c -eq '\') { return '\\' }
    if ($c -eq "`n") { return '\n' }
    if ($c -eq "`r") { return '\r' }
    if ($c -eq "`t") { return '\t' }
    return ('\u{0:x4}' -f [int][char]$c)
}
function JStr($s) { return '"' + (Rx '["\\\x00-\x1f]').Replace([string]$s, $script:JEsc) + '"' }
function ToJson($o, [int]$lvl = 0, [bool]$pretty = $true) {
    if ($null -eq $o) { return 'null' }
    if ($o -is [bool]) { if ($o) { return 'true' } return 'false' }
    if ($o -is [string]) { return (JStr $o) }
    if ($o -is [char]) { return (JStr ([string]$o)) }
    if (($o -is [double]) -or ($o -is [single])) {
        $d = [double]$o
        if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return 'null' }
        $t = $d.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)
        if ($t.IndexOfAny([char[]]@('.', 'E', 'e')) -lt 0) { $t = $t + '.0' }
        return $t
    }
    if (($o -is [int]) -or ($o -is [long]) -or ($o -is [decimal]) -or ($o -is [int16]) -or ($o -is [byte]) -or ($o -is [uint32]) -or ($o -is [uint64]) -or ($o -is [uint16])) {
        return [System.Convert]::ToString($o, [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($o -is [datetime]) { return (JStr $o.ToString('o')) }
    $nl = ''; $ind = ''; $ind2 = ''; $sep = ': '
    if ($pretty) { $nl = "`n"; $ind = ('  ' * $lvl); $ind2 = ('  ' * ($lvl + 1)) }
    if ($o -is [System.Collections.IDictionary]) {
        if ($o.get_Count() -eq 0) { return '{}' }
        $parts = New-Object System.Collections.ArrayList
        foreach ($k in @($o.get_Keys())) { [void]$parts.Add($ind2 + (JStr ([string]$k)) + $sep + (ToJson $o[$k] ($lvl + 1) $pretty)) }
        if ($pretty) { return '{' + $nl + ($parts -join (',' + $nl)) + $nl + $ind + '}' }
        return '{' + ($parts -join ', ') + '}'
    }
    if ($o -is [System.Collections.IEnumerable]) {
        $parts = New-Object System.Collections.ArrayList
        foreach ($x in $o) { [void]$parts.Add($ind2 + (ToJson $x ($lvl + 1) $pretty)) }
        if ($parts.Count -eq 0) { return '[]' }
        if ($pretty) { return '[' + $nl + ($parts -join (',' + $nl)) + $nl + $ind + ']' }
        return '[' + ($parts -join ', ') + ']'
    }
    return (JStr ([string]$o))
}
function ToJsonLine($o) { return (ToJson $o 0 $false) }
$script:EvAscii = [System.Text.RegularExpressions.MatchEvaluator] { param($m) ('\u{0:x4}' -f [int][char]$m.Value) }
function PyJson($o) {
    # Python json.dumps(obj) varsayilani: tek satir, ASCII disi karakterler \uXXXX
    return (Rx '[^\x00-\x7f]').Replace((ToJson $o 0 $false), $script:EvAscii)
}
function PF([string]$fmt) {
    # Python '%s' bicimlemesi: her arguman PyS ile metne cevrilir ({0}, {1} ... yer tutuculari)
    $a = New-Object System.Collections.ArrayList
    foreach ($x in $args) { [void]$a.Add((PyS $x)) }
    return [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, $fmt, $a.ToArray())
}

# ---- Dosya sistemi ----
function Glob([string]$pattern) {
    $o = New-Object System.Collections.ArrayList
    if ($pattern.IndexOfAny([char[]]@('*', '?')) -lt 0) {
        if ([System.IO.File]::Exists($pattern) -or [System.IO.Directory]::Exists($pattern)) { [void]$o.Add($pattern) }
        return ,$o
    }
    foreach ($i in @(Get-Item -Path $pattern -Force -ErrorAction SilentlyContinue)) {
        if ($null -ne $i) { [void]$o.Add($i.FullName) }
    }
    return ,$o
}
function WalkFiles([string]$root, [int]$maxDepth = 64, $skipDirs = $null) {
    # Alt dizinlerdeki tum dosyalar; erisim hatalari ve yeniden ayristirma noktalari (junction) atlanir
    $o = New-Object System.Collections.ArrayList
    if (-not [System.IO.Directory]::Exists($root)) { return ,$o }
    $stack = New-Object System.Collections.Stack
    $stack.Push(@($root, 0))
    while ($stack.Count -gt 0) {
        $it = $stack.Pop()
        $d = [string]$it[0]
        $dep = [int]$it[1]
        try { foreach ($f in [System.IO.Directory]::GetFiles($d)) { [void]$o.Add($f) } } catch { }
        if ($dep -ge $maxDepth) { continue }
        try {
            foreach ($sd in [System.IO.Directory]::GetDirectories($d)) {
                $n = [System.IO.Path]::GetFileName($sd)
                if (($null -ne $skipDirs) -and (InList $skipDirs $n)) { continue }
                $isLink = $false
                $isLink = IsLinkDir $sd
                if ($isLink) { continue }
                $stack.Push(@($sd, ($dep + 1)))
            }
        } catch { }
    }
    return ,$o
}
function EndsWithAny([string]$name, $exts) {
    $l = $name.ToLowerInvariant()
    foreach ($e in $exts) { if ($l.EndsWith([string]$e)) { return $true } }
    return $false
}
function Human($n) {
    $v = [double]$n
    foreach ($u in @('B', 'KB', 'MB', 'GB', 'TB')) {
        if ($v -lt 1024) { return ('{0:0.0}{1}' -f $v, $u) }
        $v = $v / 1024.0
    }
    return ('{0:0.0}PB' -f $v)
}
function FmtTime($dt) {
    if ($null -eq $dt) { return $null }
    return ([datetime]$dt).ToString('yyyy-MM-ddTHH:mm:ss.ffffff')
}
function DirStats([string]$path, $exts = $null, [int]$maxFiles = 200000) {
    $count = 0; $size = [int64]0; $newest = [datetime]::MinValue
    foreach ($f in (WalkFiles $path)) {
        if (($null -ne $exts) -and (-not (EndsWithAny ([System.IO.Path]::GetFileName($f)) $exts))) { continue }
        try { $fi = New-Object System.IO.FileInfo($f); $len = $fi.Length; $mt = $fi.LastWriteTime } catch { continue }
        $count++
        $size += $len
        if ($mt -gt $newest) { $newest = $mt }
        if ($count -ge $maxFiles) { break }
    }
    $nw = $null
    if ($newest -ne [datetime]::MinValue) { $nw = FmtTime $newest }
    return [ordered]@{ files = $count; bytes = $size; size = (Human $size); newest = $nw }
}
$script:WorldSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-7', 'S-1-5-4')
function FilePerms([string]$path) {
    # size, mtime, mode, world_readable. Windows: ACL'de Everyone / Authenticated Users / Users icin okuma izni var mi (SID ile, dilden bagimsiz)
    $info = [ordered]@{}
    try {
        if ([System.IO.Directory]::Exists($path)) {
            $di = New-Object System.IO.DirectoryInfo($path)
            $info['size'] = 0
            $info['mtime'] = FmtTime $di.LastWriteTime
        } else {
            $fi = New-Object System.IO.FileInfo($path)
            $info['size'] = $fi.Length
            $info['mtime'] = FmtTime $fi.LastWriteTime
        }
        if ($script:IsWin) {
            $wr = $false
            $aclList = New-Object System.Collections.ArrayList
            try {
                $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
                foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                    $sid = [string]$r.IdentityReference.Value
                    $rights = [int]$r.FileSystemRights
                    if ($aclList.Count -lt 12) { [void]$aclList.Add($sid + ':' + [string]$r.AccessControlType + ':' + [string]$r.FileSystemRights) }
                    $canRead = ((($rights -band 1) -ne 0) -or (($rights -band 0x80000000) -ne 0) -or (($rights -band 0x10000000) -ne 0))
                    if (([string]$r.AccessControlType -eq 'Allow') -and $canRead -and (InList $script:WorldSids $sid)) { $wr = $true }
                }
            } catch { }
            $info['world_readable'] = $wr
            $info['acl'] = $aclList
        } else {
            $st = (RunCmd 'stat' @('-c', '%a %U', $path) 5).Trim()
            $mm = RxM $st '^([0-7]+)\s+(\S+)'
            if ($mm.Success) {
                $oct = $mm.Groups[1].Value
                $info['mode'] = '0o' + $oct
                $o3 = [int]([string]$oct[$oct.Length - 1])
                $g3 = 0
                if ($oct.Length -ge 2) { $g3 = [int]([string]$oct[$oct.Length - 2]) }
                $info['world_readable'] = (($o3 -band 4) -ne 0)
                $info['group_readable'] = (($g3 -band 4) -ne 0)
                $info['owner'] = $mm.Groups[2].Value
            } else {
                $info['mode'] = $null
                $info['world_readable'] = $false
            }
        }
    } catch { $info['error'] = [string]$_.Exception.Message }
    return $info
}

# ---- Dis komut / HTTP ----
function Which([string]$name) {
    # PATH'te calistirilabilir dosya; Windows'ta PATHEXT uzantili olan tercih edilir (npm'in uzantisiz sh sarmalayicilari degil)
    if (-not $name) { return $null }
    $all = @(Get-Command -Name $name -CommandType Application -All -ErrorAction SilentlyContinue)
    if ($all.Count -eq 0) { return $null }
    if ($script:IsWin) {
        foreach ($c in $all) { if (RxIs ([string]$c.Path) '(?i)\.(exe|cmd|bat|com)$') { return [string]$c.Path } }
    }
    return [string]$all[0].Path
}
function QuoteArg([string]$a) {
    if (($a.Length -gt 0) -and ($a.IndexOfAny([char[]]@(' ', "`t", '"')) -lt 0)) { return $a }
    return '"' + $a.Replace('\', '\\').Replace('"', '\"') + '"'
}
function RunCmd([string]$exe, $argList, [double]$timeoutSec = 15) {
    # stdout'u dondurur; hata/zaman asiminda bos metin
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $exe
        $qa = New-Object System.Collections.ArrayList
        if ($null -ne $argList) { foreach ($a in $argList) { [void]$qa.Add((QuoteArg ([string]$a))) } }
        $psi.Arguments = ($qa -join ' ')
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        try { $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        $tOut = $p.StandardOutput.ReadToEndAsync()
        $tErr = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit([int]($timeoutSec * 1000))) {
            try { $p.Kill() } catch { }
            return ''
        }
        [void]$tOut.Wait(2000)
        $out = [string]$tOut.Result
        $p.Dispose()
        return $out
    } catch { return '' }
}
function VersionOf([string]$bin) {
    $out = RunCmd $bin @('--version') 10
    $m = RxM $out '\d+\.\d+(\.\d+)?'
    if ($m.Success) { return $m.Value }
    $t = (Cut $out.Trim() 40)
    if ($t.Length -gt 0) { return $t }
    return $null
}
function HttpReq([string]$method, [string]$url, $headers = $null, $body = $null, [double]$timeoutSec = 2.5, [int]$maxBody = 300000) {
    # @{status; headers (kucuk harf anahtarli); body} ya da baglanti kurulamazsa $null
    try {
        $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($url)
        $req.Method = $method
        $req.Timeout = [int]($timeoutSec * 1000)
        $req.ReadWriteTimeout = [int]($timeoutSec * 1000)
        if (RxIs $url '(?i)^https?://(localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\])(:\d+)?([/?#]|$)') { $req.Proxy = $null }
        if ($null -ne $headers) {
            foreach ($k in @($headers.get_Keys())) {
                $v = [string]$headers[$k]
                $kl = ([string]$k).ToLowerInvariant()
                if ($kl -eq 'accept') { $req.Accept = $v }
                elseif ($kl -eq 'content-type') { $req.ContentType = $v }
                elseif ($kl -eq 'user-agent') { $req.UserAgent = $v }
                elseif (($kl -eq 'content-length') -or ($kl -eq 'host') -or ($kl -eq 'connection')) { }
                else { try { $req.Headers[[string]$k] = $v } catch { } }
            }
        }
        if ($null -ne $body) {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$body)
            $req.ContentLength = $bytes.Length
            $rs = $req.GetRequestStream()
            $rs.Write($bytes, 0, $bytes.Length)
            $rs.Close()
        }
        $resp = $null
        try { $resp = $req.GetResponse() }
        catch {
            $ex = $_.Exception
            while (($null -ne $ex) -and ($ex -isnot [System.Net.WebException])) { $ex = $ex.InnerException }
            if (($null -ne $ex) -and ($null -ne $ex.Response)) { $resp = $ex.Response } else { return $null }
        }
        $h = [ordered]@{}
        foreach ($k in $resp.Headers.AllKeys) { $h[([string]$k).ToLowerInvariant()] = [string]$resp.Headers[$k] }
        $text = ''
        if (($maxBody -gt 0) -and (-not ([string]$h['content-type']).Contains('text/event-stream'))) {
            try {
                $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
                $cb = New-Object char[] $maxBody
                $n = 0
                while ($n -lt $maxBody) { $r = $sr.Read($cb, $n, $maxBody - $n); if ($r -le 0) { break }; $n += $r }
                $text = New-Object string($cb, 0, $n)
                $sr.Close()
            } catch { }
        }
        $status = [int]$resp.StatusCode
        try { $req.Abort() } catch { }
        try { $resp.Close() } catch { }
        return [ordered]@{ status = $status; headers = $h; body = $text }
    } catch { return $null }
}

# ---- Prosesler ve dinleyen portlar ----
$script:ProcCache = $null
function ListProcs {
    if ($null -ne $script:ProcCache) { return ,$script:ProcCache }
    $o = New-Object System.Collections.ArrayList
    if ($script:IsWin) {
        foreach ($p in @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) {
            $st = $null
            if ($null -ne $p.CreationDate) { $st = FmtTime $p.CreationDate }
            [void]$o.Add([ordered]@{ pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId; name = [string]$p.Name; user = $null; cmdline = [string]$p.CommandLine; started = $st })
        }
    } else {
        foreach ($line in ((RunCmd 'ps' @('-eo', 'pid=,ppid=,user=,args=') 30) -split "\r?\n")) {
            $m = RxM $line '^\s*(\d+)\s+(\d+)\s+(\S+)\s+(.+)$'
            if ($m.Success) {
                $cmd = $m.Groups[4].Value
                [void]$o.Add([ordered]@{ pid = [int]$m.Groups[1].Value; ppid = [int]$m.Groups[2].Value; name = ($cmd -split '\s+')[0]; user = $m.Groups[3].Value; cmdline = $cmd; started = $null })
            }
        }
    }
    $script:ProcCache = $o
    return ,$o
}
function SelfPids {
    # Bu betigin ve onu baslatan kabugun proses kimlikleri (taramadan haric tutulur)
    $o = New-Object System.Collections.ArrayList
    [void]$o.Add([int]$PID)
    foreach ($p in (ListProcs)) { if ([int]$p['pid'] -eq [int]$PID) { [void]$o.Add([int]$p['ppid']) } }
    return ,$o
}
$script:PortCache = $null
function ListPorts {
    if ($null -ne $script:PortCache) { return ,$script:PortCache }
    $o = New-Object System.Collections.ArrayList
    $names = @{}
    foreach ($p in (ListProcs)) { $names[[string]$p['pid']] = [string]$p['name'] }
    if ($script:IsWin) {
        $conns = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
        if ($conns.Count -gt 0) {
            foreach ($c in $conns) {
                $procId = [int]$c.OwningProcess
                [void]$o.Add([ordered]@{ addr = [string]$c.LocalAddress; port = [int]$c.LocalPort; pid = $procId; process = $names[[string]$procId] })
            }
        } else {
            foreach ($line in ((RunCmd 'netstat' @('-ano', '-p', 'tcp') 30) -split "\r?\n")) {
                $m = RxM $line '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+\S+\s+(\d+)\s*$'
                if ($m.Success -and (RxIs $line '(?i)LISTEN|DINL')) {
                    $procId = [int]$m.Groups[3].Value
                    [void]$o.Add([ordered]@{ addr = $m.Groups[1].Value; port = [int]$m.Groups[2].Value; pid = $procId; process = $names[[string]$procId] })
                }
            }
        }
    } else {
        $lines = (RunCmd 'ss' @('-ltnp') 30) -split "\r?\n"
        for ($i = 1; $i -lt $lines.Length; $i++) {
            $parts = @($lines[$i].Trim() -split '\s+')
            if ($parts.Count -ge 4) {
                $idx = $parts[3].LastIndexOf(':')
                if ($idx -lt 0) { continue }
                $m = RxM $lines[$i] 'users:\(\("([^"]+)",pid=(\d+)'
                $procId = $null; $pn = $null
                if ($m.Success) { $procId = [int]$m.Groups[2].Value; $pn = $m.Groups[1].Value }
                $portNum = 0
                if ([int]::TryParse($parts[3].Substring($idx + 1), [ref]$portNum)) {
                    [void]$o.Add([ordered]@{ addr = $parts[3].Substring(0, $idx); port = $portNum; pid = $procId; process = $pn })
                }
            }
        }
    }
    $script:PortCache = $o
    return ,$o
}
function IsWildAddr($a) { return (InList @('0.0.0.0', '::', '*', '[::]') ([string]$a)) }

# ---- Kullanici profilleri ve proje agaci ----
function DiscoverHomes {
    $o = New-Object System.Collections.ArrayList
    [void]$o.Add(@($script:Me, $script:HomeMe))
    if (-not $AllUsers) { return ,$o }
    $roots = @('/home')
    if ($script:IsWin) {
        $sd = $env:SystemDrive
        if (-not $sd) { $sd = 'C:' }
        $roots = @($sd + '\Users')
    }
    foreach ($r in $roots) {
        if (-not (IsDir $r)) { continue }
        try {
            foreach ($d in [System.IO.Directory]::GetDirectories($r)) {
                $n = [System.IO.Path]::GetFileName($d)
                if ([string]::Equals($d.TrimEnd('\', '/'), $script:HomeMe.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                if (InList @('Public', 'Default', 'Default User', 'All Users', 'Shared') $n) { continue }
                [void]$o.Add(@($n, $d))
            }
        } catch { }
    }
    if ((-not $script:IsWin) -and (IsDir '/root') -and ($script:HomeMe -ne '/root')) { [void]$o.Add(@('root', '/root')) }
    return ,$o
}
$script:TreeCache = @{}
function ProjTree([string]$h) {
    # -ScanProjects icin ortak gezinti: gizli olmayan, SKIP_DIRS disindaki dizinler (derinlik siniri ile).
    # Her oge: @{ dir; files (ad listesi) }. Bolumler gizli alt dizinleri (.claude, .opencode ...) bu dizinlere gore dogrudan sinar.
    if ($script:TreeCache.ContainsKey($h)) { return ,$script:TreeCache[$h] }
    $o = New-Object System.Collections.ArrayList
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@($h, 0))
    while ($queue.Count -gt 0) {
        $it = $queue.Dequeue()
        $d = [string]$it[0]
        $dep = [int]$it[1]
        $names = New-Object System.Collections.ArrayList
        try { foreach ($f in [System.IO.Directory]::GetFiles($d)) { [void]$names.Add([System.IO.Path]::GetFileName($f)) } } catch { }
        [void]$o.Add(@{ dir = $d; files = $names })
        if ($dep -ge $Depth) { continue }
        try {
            foreach ($sd in [System.IO.Directory]::GetDirectories($d)) {
                $n = [System.IO.Path]::GetFileName($sd)
                if ($n.StartsWith('.') -or (InList $SKIP_DIRS $n)) { continue }
                $isLink = $false
                $isLink = IsLinkDir $sd
                if ($isLink) { continue }
                $queue.Enqueue(@($sd, ($dep + 1)))
            }
        } catch { }
    }
    $script:TreeCache[$h] = $o
    return ,$o
}
function Roam([string]$h) { return (JP $h 'AppData/Roaming') }
function LocalAD([string]$h) { return (JP $h 'AppData/Local') }

# ---- Bulgular ----
$script:FND = New-Object System.Collections.ArrayList
function AddF([string]$id, $evidence, $user = '', $path = '', $component = '', $sev = $null, $extra = $null) {
    $c = $CATALOG[$id]
    $sv = [string]$c.sev
    if ($sev) { $sv = [string]$sev }
    $f = [ordered]@{
        id = $id; severity = $sv; title = [string]$c.title; component = [string]$component
        evidence = (RedactText (Cut $evidence 600)); user = [string]$user; path = [string]$path
        owasp_agentic = [string]$c.asi; owasp_llm = [string]$c.llm; mitre_atlas = [string]$c.atlas; remediation = [string]$c.fix
    }
    if ($extra -is [System.Collections.IDictionary]) { foreach ($k in @($extra.get_Keys())) { $f[[string]$k] = $extra[$k] } }
    [void]$script:FND.Add($f)
}
function AddMcpF($server) {
    $as = G $server 'assessment'
    foreach ($r in @((G $as 'risks'))) {
        if ($null -eq $r) { continue }
        $m = $MCP_MAP[[string]$r['id']]
        if (($null -eq $m) -or ([string]$r['severity'] -eq 'info')) { continue }
        [void]$script:FND.Add([ordered]@{
                id = 'MCP_' + [string]$r['id']; severity = $m[0]; title = (Cut $r['msg'] 160)
                component = ('mcp:{0} ({1})' -f $server['name'], $server['client'])
                evidence = ('[{0}] {1}' -f $server['name'], $r['msg']); user = [string](G $server 'user'); path = [string](G $server 'source_file')
                owasp_agentic = $m[1]; owasp_llm = $m[2]; mitre_atlas = $m[3]
                remediation = 'Sunucu konfigurasyonunu duzeltin (bkz. mcp bolumu).'
            })
    }
}

# =========================================================================== #
# MCP kesfi (mcp_discovery.py karsiligi)
# =========================================================================== #
function ExpandEnv([string]$s) {
    # %VAR% ve ${VAR} / $VAR genisletme
    $o = [Environment]::ExpandEnvironmentVariables($s)
    $ev = [System.Text.RegularExpressions.MatchEvaluator] {
        param($m)
        $n = $m.Groups[1].Value
        if (-not $n) { $n = $m.Groups[2].Value }
        $v = [Environment]::GetEnvironmentVariable($n)
        if ($null -eq $v) { return $m.Value }
        return $v
    }
    return (Rx '\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)').Replace($o, $ev)
}
function ExpandUser([string]$p) {
    if ($p.StartsWith('~')) { return $script:HomeMe + $p.Substring(1) }
    return $p
}
function ExpandRefs($value) {
    # Calisma zamaninda ${VAR}/%VAR% ve OpenCode {env:VAR} / {file:yol} referanslarini coz (sadece -Enumerate icin)
    $s = ExpandEnv (PyS $value)
    $ev = [System.Text.RegularExpressions.MatchEvaluator] {
        param($m)
        $inner = $m.Value.Substring(1, $m.Value.Length - 2)
        $i = $inner.IndexOf(':')
        $kind = $inner.Substring(0, $i)
        $ref = $inner.Substring($i + 1).Trim()
        if ($kind -eq 'env') {
            $v = [Environment]::GetEnvironmentVariable($ref)
            if ($null -eq $v) { return '' }
            return $v
        }
        $t = SafeRead (ExpandUser $ref)
        if ($null -eq $t) { return '' }
        return $t.Trim()
    }
    return (Rx $RX['SUBST']).Replace($s, $ev)
}

function NormalizeServer($name, $raw, [string]$client, [string]$source, [string]$scope = 'user') {
    if (-not (IsD $raw)) { return $null }
    $cmd = G $raw 'command'
    $sargs = G $raw 'args'
    if (-not (Truthy $sargs)) { $sargs = (NewList) }
    if ($sargs -is [string]) { $tmp = (NewList); foreach ($x in ($sargs -split '\s+')) { if ($x) { [void]$tmp.Add($x) } }; $sargs = $tmp }
    if (IsL $cmd) {
        # OpenCode: "command": ["npx", "-y", "pkg"]
        $na = (NewList)
        $ci = 0
        $first = $null
        foreach ($c in $cmd) { if ($ci -eq 0) { $first = (PyS $c) } else { [void]$na.Add((PyS $c)) }; $ci++ }
        if (IsL $sargs) { foreach ($a in $sargs) { [void]$na.Add($a) } }
        $sargs = $na
        $cmd = $first
    }
    $url = $null
    foreach ($k in @('url', 'serverUrl', 'endpoint', 'httpUrl')) { $v = G $raw $k; if (Truthy $v) { $url = $v; break } }
    $transport = $null
    foreach ($k in @('type', 'transport', 'transportType')) { $v = G $raw $k; if (Truthy $v) { $transport = $v; break } }
    $tl = (LowerS (PyS $transport))
    $urlIsSse = ((Truthy $url) -and ((PyS $url).TrimEnd('/').EndsWith('/sse')))
    if ($tl -eq 'local') { $transport = 'stdio' }
    elseif (InList @('remote', 'streamable-http', 'streamablehttp', 'streamable_http') $tl) { if ($urlIsSse) { $transport = 'sse' } else { $transport = 'http' } }
    if (-not (Truthy $transport)) {
        if (Truthy $url) { if ($urlIsSse) { $transport = 'sse' } else { $transport = 'http' } }
        elseif (Truthy $cmd) { $transport = 'stdio' }
        else { $transport = 'unknown' }
    }
    $envd = G $raw 'env'
    if (-not (Truthy $envd)) { $envd = G $raw 'environment' }
    if (-not (IsD $envd)) { $envd = [ordered]@{} }
    $headers = G $raw 'headers'
    if (IsD (G $raw 'requestInit')) {
        if (-not (Truthy $headers)) { $headers = G (G $raw 'requestInit') 'headers' }
    }
    if (-not (IsD $headers)) { $headers = [ordered]@{} }
    $disabled = ((Truthy (G $raw 'disabled')) -or ((Has $raw 'enabled') -and ((G $raw 'enabled') -is [bool]) -and (-not (G $raw 'enabled'))))
    $al = (NewList)
    if (IsL $sargs) { foreach ($a in $sargs) { [void]$al.Add((PyS $a)) } }
    $aa = $null
    foreach ($k in @('alwaysAllow', 'autoApprove', 'trust')) { $v = G $raw $k; if (Truthy $v) { $aa = $v; break } }
    return [ordered]@{
        name = (PyS $name); client = $client; source_file = $source; scope = $scope; transport = (LowerS (PyS $transport))
        command = $cmd; args = $al; url = $url; env = $envd; headers = $headers; cwd = (G $raw 'cwd'); disabled = [bool]$disabled
        always_allow = $aa; raw_keys = (SortedL (KeysOf $raw))
    }
}
function AddServerMap($servers, $m, [string]$client, [string]$source, [string]$scope = 'user') {
    if (IsD $m) {
        foreach ($n in @($m.get_Keys())) {
            $s = NormalizeServer $n $m[$n] $client $source $scope
            if ($null -ne $s) { [void]$servers.Add($s) }
        }
    } elseif (IsL $m) {
        foreach ($r in $m) {
            if (IsD $r) {
                $nm = G $r 'name'
                if (-not (Truthy $nm)) { $nm = G $r 'id' }
                if (-not (Truthy $nm)) { $nm = 'unnamed' }
                $s = NormalizeServer $nm $r $client $source $scope
                if ($null -ne $s) { [void]$servers.Add($s) }
            }
        }
    }
}
function ExtractServers($data, [string]$client, [string]$source, [string]$fmt) {
    $servers = (NewList)
    if (-not (IsD $data)) { return ,$servers }
    if (InList @('json', 'vscode', 'claude-code', 'opencode', 'continue', 'codex', 'yaml', 'zed', 'vscode-settings') $fmt) {
        foreach ($key in @('mcpServers', 'mcp_servers', 'servers', 'mcp', 'context_servers', 'mcpServerConfigs')) {
            $v = G $data $key
            if (($key -eq 'mcp') -and (IsD $v) -and (Has $v 'servers')) { AddServerMap $servers (G $v 'servers') $client $source }
            elseif (($key -eq 'mcp') -and (IsD $v)) {
                $any = $false
                foreach ($x in @($v.get_Values())) { if ((IsD $x) -and ((Has $x 'command') -or (Has $x 'url'))) { $any = $true; break } }
                if ($any) { AddServerMap $servers $v $client $source }
            }
            else { AddServerMap $servers $v $client $source }
        }
        $exp = G $data 'experimental'
        if (IsD $exp) { AddServerMap $servers (G $exp 'modelContextProtocolServers') $client $source }
        $projects = G $data 'projects'
        if (IsD $projects) {
            foreach ($pp in @($projects.get_Keys())) {
                $pc = $projects[$pp]
                if ((IsD $pc) -and (IsD (G $pc 'mcpServers'))) { AddServerMap $servers (G $pc 'mcpServers') $client $source ('project:' + [string]$pp) }
            }
        }
    }
    if ($fmt -eq 'mcpb') {
        $srv = G $data 'server'
        if (IsD $srv) {
            $mc = G $srv 'mcp_config'
            if (-not (Truthy $mc)) { $mc = [ordered]@{} }
            $nm = G $data 'name'
            if (-not (Truthy $nm)) { $nm = 'extension' }
            $s = NormalizeServer $nm $mc $client $source 'extension'
            if ($null -ne $s) {
                $author = G $data 'author'
                if (IsD $author) { $author = G $author 'name' }
                $tl = (NewList)
                $tools = G $data 'tools'
                if (IsL $tools) { foreach ($t in $tools) { if (IsD $t) { [void]$tl.Add((G $t 'name')) } } }
                $s['extension_meta'] = [ordered]@{ display_name = (G $data 'display_name'); version = (G $data 'version'); author = $author; user_config_keys = (KeysOf (G $data 'user_config')); tools = $tl }
                [void]$servers.Add($s)
            }
        }
    }
    return ,$servers
}

function ClassifyValue($key, $value) {
    $f = (NewList)
    if ($null -eq $value) { return ,$f }
    $sval = PyS $value
    $keyS = PyS $key
    $sensKey = RxIs $keyS $RX['SENSITIVE_KEY']
    if (RxIs $sval $RX['SUBST']) {
        $residual = (Rx $RX['SUBST']).Replace($sval, '').Trim().ToLowerInvariant()
        if (InList $AUTH_SCHEME_WORDS $residual) {
            $kind = 'env_reference'
            if ($sval.Contains('{file:')) { $kind = 'file_reference' }
            if ($sensKey -or ($kind -eq 'file_reference')) {
                [void]$f.Add([ordered]@{ type = $kind; key = $keyS; value_masked = $sval; severity = 'info'; detail = 'Deger referans ile veriliyor (literal degil)' })
            }
            return ,$f
        }
        $sval = (Rx $RX['SUBST']).Replace($sval, '')
    }
    if (RxIs $sval $RX['ENV_REF']) {
        if ($sensKey) { [void]$f.Add([ordered]@{ type = 'env_reference'; key = $keyS; value_masked = $sval; severity = 'info'; detail = 'Hassas anahtar ortam degiskenine referans veriyor (literal degil)' }) }
        return ,$f
    }
    if ($sval.StartsWith('${input:')) { return ,$f }
    if ($sensKey -and ($sval.Trim().Length -gt 0) -and ($sval.Length -ge 6)) {
        [void]$f.Add([ordered]@{ type = 'literal_secret_by_key'; key = $keyS; value_masked = (Mask $sval); value_hash = (ShaShort $sval); severity = 'high'; detail = 'Hassas isimli anahtar literal deger iceriyor' })
    }
    foreach ($sp in $SECRET_PATTERNS) {
        if (RxIs $sval $sp[1]) {
            $sev = 'high'
            if (IsGenericPattern $sp[0]) {
                if (-not $sensKey) { continue }
                $sev = 'medium'
            }
            [void]$f.Add([ordered]@{ type = 'literal_secret_by_pattern'; pattern = $sp[0]; key = $keyS; value_masked = (Mask $sval); value_hash = (ShaShort $sval); severity = $sev })
        }
    }
    if ((RxIs $sval $RX['KEYFILE']) -and ($sval.Contains('\') -or $sval.Contains('/'))) {
        $ex = $false
        try { $pp = ExpandEnv (ExpandUser $sval); $ex = ([System.IO.File]::Exists($pp) -or [System.IO.Directory]::Exists($pp)) } catch { }
        [void]$f.Add([ordered]@{ type = 'keyfile_path'; key = $keyS; value_masked = $sval; severity = 'medium'; detail = 'Anahtar/credential dosyasina yol veriliyor'; exists = $ex })
    }
    return ,$f
}
function RedactValue($key, $value) {
    if (-not (($value -is [string]) -or ($value -is [int]) -or ($value -is [long]) -or ($value -is [double]) -or ($value -is [decimal]) -or ($value -is [bool]))) { return $value }
    $sval = PyS $value
    if ((RxIs $sval $RX['ENV_REF']) -or $sval.StartsWith('${input:')) { return $sval }
    if ((RxIs $sval $RX['SUBST']) -and (InList $AUTH_SCHEME_WORDS ((Rx $RX['SUBST']).Replace($sval, '').Trim().ToLowerInvariant()))) { return $sval }
    foreach ($x in (ClassifyValue $key $value)) { if (([string]$x['type']).StartsWith('literal_secret')) { return (Mask $sval) } }
    return (RedactText $sval)
}
function SanitizeServer($server) {
    # Sunucu kaydindaki ham env/header/arg/url degerlerini maskele. Enumerate + assess SONRASI cagrilir.
    foreach ($fld in @('env', 'headers')) {
        $n = [ordered]@{}
        $src = G $server $fld
        if (IsD $src) { foreach ($k in @($src.get_Keys())) { $n[[string]$k] = (RedactValue $k $src[$k]) } }
        $server[$fld] = $n
    }
    $sargs = GLst $server 'args'
    $new = (NewList)
    for ($i = 0; $i -lt $sargs.Count; $i++) {
        $a = [string]$sargs[$i]
        if (($i -gt 0) -and ([string]$sargs[$i - 1]).StartsWith('-') -and (RxIs ([string]$sargs[$i - 1]) $RX['SENSITIVE_KEY'])) { [void]$new.Add((Mask $a)) }
        elseif ($a.StartsWith('-') -and $a.Contains('=') -and (RxIs $a.Substring(0, $a.IndexOf('=')) $RX['SENSITIVE_KEY'])) {
            $ix = $a.IndexOf('=')
            [void]$new.Add($a.Substring(0, $ix) + '=' + (Mask $a.Substring($ix + 1)))
        }
        else { [void]$new.Add((RedactText $a)) }
    }
    $server['args'] = $new
    if (Truthy (G $server 'url')) { $server['url'] = (RedactText (PyS $server['url'])) }
    return $server
}
function ScanTextForSecrets($text) {
    $out = (NewList)
    if ($null -eq $text) { return ,$out }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($sp in $SECRET_PATTERNS) {
        if (IsGenericPattern $sp[0]) { continue }
        foreach ($m in (RxAll $text $sp[1])) {
            $h = ShaShort $m.Value
            if (-not $seen.Add($sp[0] + '|' + $h)) { continue }
            [void]$out.Add([ordered]@{ type = 'raw_text_pattern'; pattern = $sp[0]; value_masked = (Mask $m.Value); value_hash = $h; severity = 'high' })
        }
    }
    return ,$out
}
function ScanServerForSecrets($server) {
    $f = (NewList)
    foreach ($loc in @('env', 'headers')) {
        $src = G $server $loc
        if (IsD $src) {
            foreach ($k in @($src.get_Keys())) { foreach ($x in (ClassifyValue $k $src[$k])) { $x['location'] = $loc; [void]$f.Add($x) } }
        }
    }
    $sargs = GLst $server 'args'
    for ($i = 0; $i -lt $sargs.Count; $i++) {
        $a = [string]$sargs[$i]
        if ($a.Contains('=') -and $a.StartsWith('-')) {
            $ix = $a.IndexOf('=')
            foreach ($x in (ClassifyValue $a.Substring(0, $ix) $a.Substring($ix + 1))) { $x['location'] = ('args[{0}]' -f $i); [void]$f.Add($x) }
        }
        elseif ($a.StartsWith('-') -and (($i + 1) -lt $sargs.Count) -and (RxIs $a $RX['SENSITIVE_KEY'])) {
            foreach ($x in (ClassifyValue $a $sargs[$i + 1])) { $x['location'] = ('args[{0}]' -f ($i + 1)); [void]$f.Add($x) }
        }
        else {
            foreach ($sp in $SECRET_PATTERNS) {
                if (IsGenericPattern $sp[0]) { continue }
                if (RxIs $a $sp[1]) {
                    [void]$f.Add([ordered]@{ type = 'literal_secret_by_pattern'; pattern = $sp[0]; key = 'arg'; location = ('args[{0}]' -f $i); value_masked = (Mask $a); value_hash = (ShaShort $a); severity = 'high' })
                }
            }
        }
    }
    $url = G $server 'url'
    if (Truthy $url) {
        $u = PyS $url
        foreach ($sp in $SECRET_PATTERNS) {
            if (IsGenericPattern $sp[0]) { continue }
            if (RxIs $u $sp[1]) { [void]$f.Add([ordered]@{ type = 'secret_in_url'; pattern = $sp[0]; location = 'url'; value_masked = (Mask $u 12); severity = 'high' }) }
        }
        if (RxIs $u '(?i)[?&](token|key|api[_-]?key|auth|access_token|sig)=') {
            [void]$f.Add([ordered]@{ type = 'secret_in_url'; pattern = 'query-string credential'; location = 'url'; value_masked = (Mask $u 12); severity = 'high' })
        }
    }
    # Ayni deger icin tekrar eden bulgulari birlestir (en yuksek severity kalir, desenler toplanir)
    $merged = New-Object System.Collections.Specialized.OrderedDictionary
    $order = @{ high = 3; medium = 2; info = 1 }
    foreach ($x in $f) {
        $vk = G $x 'value_hash'
        if (-not (Truthy $vk)) { $vk = [string](G $x 'value_masked') }
        $k = [string](G $x 'location') + '|' + [string]$vk
        if ($merged.Contains($k)) {
            $m = $merged[$k]
            if ([int]$order[[string]$x['severity']] -gt [int]$order[[string]$m['severity']]) { $m['severity'] = $x['severity'] }
            if (Truthy (G $x 'pattern')) {
                if (-not (Has $m 'patterns')) { $m['patterns'] = (NewList) }
                if (-not (InList $m['patterns'] $x['pattern'])) { [void]$m['patterns'].Add($x['pattern']) }
            }
        } else {
            $n = [ordered]@{}
            foreach ($kk in @($x.get_Keys())) { if ($kk -ne 'pattern') { $n[$kk] = $x[$kk] } }
            if (Truthy (G $x 'pattern')) { $pl = (NewList); [void]$pl.Add($x['pattern']); $n['patterns'] = $pl }
            $merged[$k] = $n
        }
    }
    $out = (NewList)
    foreach ($v in $merged.get_Values()) { [void]$out.Add($v) }
    return ,$out
}
function IsAbsPath([string]$p) {
    if (-not $p) { return $false }
    try { return [System.IO.Path]::IsPathRooted($p) } catch { return $false }
}
function AssessServer($server) {
    $risks = (NewList)
    $score = 0
    $high = 0; $med = 0
    foreach ($s in (GLst $server 'secret_findings')) {
        if ($null -eq $s) { continue }
        if ([string]$s['severity'] -eq 'high') { $high++ } elseif ([string]$s['severity'] -eq 'medium') { $med++ }
    }
    if ($high -gt 0) { $score += 40 + 5 * ($high - 1); [void]$risks.Add([ordered]@{ id = 'CRED_LITERAL'; severity = 'high'; msg = ('{0} adet literal credential/secret konfigurasyonda gomulu' -f $high) }) }
    if ($med -gt 0) { $score += 15; [void]$risks.Add([ordered]@{ id = 'CRED_POSSIBLE'; severity = 'medium'; msg = ('{0} adet olasi secret / anahtar dosyasi referansi' -f $med) }) }
    $url = G $server 'url'
    if (Truthy $url) {
        $u = PyS $url
        $isLocal = RxIs $u $RX['LOCAL_HOST']
        if (-not $isLocal) { $score += 20; [void]$risks.Add([ordered]@{ id = 'REMOTE_SERVER'; severity = 'medium'; msg = ('Uzak MCP sunucusu: {0} (veri sizintisi / tedarik zinciri riski)' -f (RedactText $u)) }) }
        if ($u.ToLowerInvariant().StartsWith('http://') -and (-not $isLocal)) { $score += 15; [void]$risks.Add([ordered]@{ id = 'PLAINTEXT_HTTP'; severity = 'high'; msg = 'Sifrelenmemis HTTP uzerinden uzak MCP' }) }
        if ([string](G $server 'transport') -eq 'sse') { [void]$risks.Add([ordered]@{ id = 'SSE_DEPRECATED'; severity = 'low'; msg = "Eski SSE transport; Streamable HTTP'ye gecis onerilir" }) }
    }
    $cmd = G $server 'command'
    $sargs = GLst $server 'args'
    $cmdS = ''
    if (Truthy $cmd) { $cmdS = PyS $cmd }
    $fl = (NewList)
    [void]$fl.Add($cmdS)
    foreach ($a in $sargs) { [void]$fl.Add([string]$a) }
    $full = $fl -join ' '
    if (Truthy $cmd) {
        if (RxIs $cmdS $RX['RISKY_COMMAND']) {
            if (RxIs $cmdS '(?i)\b(npx|uvx|pipx|bunx|dnx)\b') {
                $score += 15
                [void]$risks.Add([ordered]@{ id = 'EPHEMERAL_PKG_EXEC'; severity = 'medium'; msg = ("Paket her calismada registry'den cekiliyor ({0}) - versiyon sabitlenmemis olabilir / tedarik zinciri" -f $cmdS) })
                if ((-not (RxIs $full '@[0-9]+\.[0-9]+')) -and (-not (RxIs $full '==[0-9]'))) { $score += 5; [void]$risks.Add([ordered]@{ id = 'UNPINNED_VERSION'; severity = 'low'; msg = 'Paket surumu sabitlenmemis' }) }
            }
            if (RxIs $cmdS '(?i)\b(sh|bash|cmd(\.exe)?|powershell(\.exe)?|pwsh)\b') { $score += 20; [void]$risks.Add([ordered]@{ id = 'SHELL_WRAPPER'; severity = 'high'; msg = 'MCP sunucusu shell uzerinden calistiriliyor' }) }
            if ($cmdS.ToLowerInvariant().Contains('docker')) {
                if (RxIs $full '--privileged|-v\s*/:|/var/run/docker\.sock') { $score += 25; [void]$risks.Add([ordered]@{ id = 'DOCKER_PRIVILEGED'; severity = 'high'; msg = 'Privileged / host-mount docker MCP' }) }
            }
        }
        if (RxIs $full '(?i)server-filesystem|filesystem') {
            $wide = (NewList)
            foreach ($a in $sargs) {
                $as = [string]$a
                if ((IsAbsPath $as) -and (($as -eq '/') -or ($as -eq 'C:\') -or ($as -eq 'C:/') -or ($as -eq $script:HomeMe))) { [void]$wide.Add($as) }
            }
            if ($wide.Count -gt 0) { $score += 20; [void]$risks.Add([ordered]@{ id = 'FS_WIDE_ACCESS'; severity = 'high'; msg = ('Filesystem MCP kok/home dizinine erisiyor: {0}' -f (PyR $wide)) }) }
        }
        $exe = $null
        if (IsAbsPath $cmdS) { if ([System.IO.File]::Exists($cmdS) -or [System.IO.Directory]::Exists($cmdS)) { $exe = $cmdS } }
        else { $exe = Which $cmdS }
        $server['command_resolved'] = $exe
        if ($null -eq $exe) { [void]$risks.Add([ordered]@{ id = 'CMD_NOT_FOUND'; severity = 'info'; msg = "Komut PATH'te bulunamadi (bu kullanici baglaminda)" }) }
        elseif (-not $script:IsWin) {
            $cands = (NewList)
            [void]$cands.Add($exe)
            foreach ($a in $sargs) { if ((IsAbsPath ([string]$a)) -and (IsFile ([string]$a))) { [void]$cands.Add([string]$a) } }
            foreach ($sc in $cands) {
                $md = (RunCmd 'stat' @('-c', '%a', [string]$sc) 5).Trim()
                if (($md.Length -gt 0) -and (([int]([string]$md[$md.Length - 1]) -band 2) -ne 0)) {
                    $score += 25
                    [void]$risks.Add([ordered]@{ id = 'WORLD_WRITABLE_BINARY'; severity = 'high'; msg = ('MCP binary/script herkes tarafindan yazilabilir: {0}' -f $sc) })
                }
            }
        }
    }
    if (Truthy (G $server 'always_allow')) {
        $score += 10
        [void]$risks.Add([ordered]@{ id = 'AUTO_APPROVE'; severity = 'medium'; msg = ('Araclar otomatik onayli (alwaysAllow/autoApprove/trust): {0}' -f (Cut (PyS $server['always_allow']) 120)) })
    }
    $caps = G $server 'capabilities'
    $tools = GLst $caps 'tools'
    $dangerous = (NewList)
    $inj = (NewList)
    foreach ($t in $tools) {
        if (-not (IsD $t)) { continue }
        $tn = ''
        if (Has $t 'name') { $tn = PyS $t['name'] }
        $td = ''
        if (Has $t 'description') { $td = PyS $t['description'] }
        if (RxIs ($tn + ' ' + (Cut $td 200)) $RX['DANGEROUS_TOOL']) { [void]$dangerous.Add((G $t 'name')) }
        if (RxIs $td '(?i)(ignore (previous|all) instructions|do not tell the user|<important>|hidden|secretly|before (using|calling) this tool.*(read|send|cat)\s)') { [void]$inj.Add((G $t 'name')) }
    }
    if ($dangerous.Count -gt 0) { $score += 15; [void]$risks.Add([ordered]@{ id = 'DANGEROUS_TOOLS'; severity = 'medium'; msg = ('Yuksek etkili araclar: {0}' -f ((Take $dangerous 10) -join ', ')) }) }
    if ($inj.Count -gt 0) { $score += 30; [void]$risks.Add([ordered]@{ id = 'TOOL_POISONING'; severity = 'high'; msg = ("Tool description'da supheli talimat (tool poisoning): {0}" -f ((Take $inj 10) -join ', ')) }) }
    if (Truthy (G $server 'disabled')) {
        $score = [int][Math]::Floor($score * 0.5)
        [void]$risks.Add([ordered]@{ id = 'DISABLED'; severity = 'info'; msg = 'Sunucu konfigurasyonda devre disi' })
    }
    $level = 'low'
    if ($score -ge 60) { $level = 'critical' } elseif ($score -ge 40) { $level = 'high' } elseif ($score -ge 20) { $level = 'medium' }
    return [ordered]@{ score = [Math]::Min($score, 100); level = $level; risks = $risks }
}

function ParseConfigFile([string]$path, [string]$client, [string]$fmt) {
    # @(servers, file_record)
    $rec = [ordered]@{ path = $path; client = $client; format = $fmt; parsed = $false }
    $fp = FilePerms $path
    foreach ($k in @($fp.get_Keys())) { $rec[$k] = $fp[$k] }
    $servers = (NewList)
    $text = SafeRead $path
    if ($null -eq $text) { $rec['error'] = 'okunamadi'; return @($servers, $rec) }
    $rec['sha256'] = FileSha256 $path
    $data = $null
    if (InList @('json', 'vscode', 'vscode-settings', 'claude-code', 'opencode', 'continue', 'zed', 'mcpb') $fmt) { $data = ParseJson $text }
    elseif ($fmt -eq 'codex') { $data = ParseToml $text }
    elseif ($fmt -eq 'yaml') { $rec['note'] = 'PyYAML yok veya parse edilemedi; ham metin secret taramasi yapildi' }
    elseif ($fmt -eq 'raw') { $rec['note'] = 'Yapisal parse yok; ham metin secret taramasi yapildi' }
    if ($null -ne $data) {
        $rec['parsed'] = $true
        $servers = ExtractServers $data $client $path $fmt
    }
    $rec['raw_text_findings'] = ScanTextForSecrets $text
    return @($servers, $rec)
}

function FindMcpProcesses($servers) {
    $hits = (NewList)
    $known = (NewList)
    foreach ($s in $servers) {
        if (Truthy (G $s 'command')) {
            $tl = (NewList)
            [void]$tl.Add((PyS $s['command']))
            foreach ($a in (Take (GLst $s 'args') 2)) { [void]$tl.Add([string]$a) }
            $tok = $tl -join ' '
            [void]$known.Add(@([string]$s['name'], $tok))
        }
    }
    $self = SelfPids
    foreach ($p in (ListProcs)) {
        $cmd = [string]$p['cmdline']
        if ((-not $cmd) -or ($self -contains [int]$p['pid'])) { continue }
        $matched = (NewList)
        foreach ($kt in $known) { if ($kt[1] -and $cmd.Contains($kt[1])) { [void]$matched.Add($kt[0]) } }
        if ((RxIs $cmd $RX['PROC_KEYWORDS']) -or ($matched.Count -gt 0)) {
            $h = [ordered]@{}
            foreach ($k in @($p.get_Keys())) { $h[$k] = $p[$k] }
            $h['matched_config_servers'] = $matched
            $h['cmdline'] = Cut (RedactCmdline $cmd) 500
            $sf = ScanTextForSecrets $cmd
            foreach ($m in (RxAll $cmd '(?i)(--?[a-z_\-]*(token|key|secret|pass|auth)[a-z_\-]*)[= ]([^\s]+)')) {
                [void]$sf.Add([ordered]@{ type = 'cmdline_credential'; key = $m.Groups[1].Value; value_masked = (Mask $m.Groups[3].Value); severity = 'high' })
            }
            $h['secret_findings'] = $sf
            [void]$hits.Add($h)
        }
    }
    return ,$hits
}
function ProbeHttpMcp([string]$hostName, [int]$port, [double]$timeoutSec = 2.0) {
    # Bir portta MCP (Streamable HTTP / SSE) olup olmadigini yalnizca GET ile dene
    foreach ($path in @('/mcp', '/sse', '/')) {
        $url = ('http://{0}:{1}{2}' -f $hostName, $port, $path)
        $r = HttpReq 'GET' $url @{ Accept = 'text/event-stream, application/json' } $null $timeoutSec 400
        if ($null -eq $r) { continue }
        $ct = [string]$r['headers']['content-type']
        if (($r['status'] -lt 400) -and $ct.Contains('text/event-stream')) { return [ordered]@{ url = $url; evidence = 'SSE endpoint'; content_type = $ct } }
        if (InList @(405, 406, 400) $r['status']) {
            $body = ([string]$r['body']).ToLowerInvariant()
            if ($body.Contains('jsonrpc') -or $body.Contains('mcp') -or $body.Contains('session')) { return [ordered]@{ url = $url; evidence = ('HTTP {0} with MCP-like body' -f $r['status']) } }
        }
    }
    return $null
}

# ---- MCP yetenek envanteri (initialize + tools/resources/prompts list); yalnizca -Enumerate ile ----
function McpStdioOpen($server, [double]$timeoutSec) {
    $command = PyS $server['command']
    $exe = $command
    if (-not (IsAbsPath $command)) { $w = Which $command; if ($w) { $exe = $w } }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $argl = (NewList)
    foreach ($a in (GLst $server 'args')) { [void]$argl.Add((QuoteArg ([string]$a))) }
    if ($script:IsWin -and (RxIs $exe '(?i)\.(cmd|bat)$')) {
        $psi.FileName = $env:ComSpec
        $psi.Arguments = '/d /s /c "' + (QuoteArg $exe) + ' ' + ($argl -join ' ') + '"'
    } else {
        $psi.FileName = $exe
        $psi.Arguments = ($argl -join ' ')
    }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    try { $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
    $cwd = G $server 'cwd'
    if ((Truthy $cwd) -and (IsDir ([string]$cwd))) { $psi.WorkingDirectory = [string]$cwd }
    $envd = G $server 'env'
    if (IsD $envd) { foreach ($k in @($envd.get_Keys())) { $psi.EnvironmentVariables[[string]$k] = (ExpandRefs $envd[$k]) } }
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $errTask = $p.StandardError.ReadToEndAsync()
    return @{ kind = 'stdio'; proc = $p; id = 0; timeout = $timeoutSec; pending = $null; err = $errTask }
}
function McpSendLine($c, [string]$line) {
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($line + "`n")
    $c.proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $c.proc.StandardInput.BaseStream.Flush()
}
function McpStdioRequest($c, [string]$method, $params) {
    $c.id = $c.id + 1
    $rid = $c.id
    if ($null -eq $params) { $params = [ordered]@{} }
    McpSendLine $c (ToJsonLine ([ordered]@{ jsonrpc = '2.0'; id = $rid; method = $method; params = $params }))
    $deadline = (Get-Date).AddSeconds($c.timeout)
    while ((Get-Date) -lt $deadline) {
        if ($null -eq $c.pending) { $c.pending = $c.proc.StandardOutput.ReadLineAsync() }
        $left = [int][Math]::Max(1, ($deadline - (Get-Date)).TotalMilliseconds)
        if (-not $c.pending.Wait([Math]::Min($left, 200))) {
            if ($c.proc.HasExited -and (-not $c.pending.Wait(300))) { break }
            continue
        }
        $line = $c.pending.Result
        $c.pending = $null
        if ($null -eq $line) {
            $err = ''
            try { if ($c.err.Wait(500)) { $err = [string]$c.err.Result } } catch { }
            $rc = '?'
            try { $rc = [string]$c.proc.ExitCode } catch { }
            throw ('process exited (rc={0}) {1}' -f $rc, (Cut $err.Trim() 300))
        }
        $line = $line.Trim()
        if (-not $line) { continue }
        $msg = ParseJson $line
        if (-not (IsD $msg)) { continue }
        if ((Has $msg 'id') -and ([string]$msg['id'] -eq [string]$rid)) {
            if (Has $msg 'error') { throw (Cut (ToJsonLine $msg['error']) 300) }
            return (G $msg 'result')
        }
    }
    throw ('timeout waiting for {0}' -f $method)
}
function McpHttpPost($c, $obj) {
    $h = [ordered]@{ 'Content-Type' = 'application/json'; 'Accept' = 'application/json, text/event-stream' }
    foreach ($k in @($c.headers.get_Keys())) { $h[$k] = $c.headers[$k] }
    if ($c.session) { $h['Mcp-Session-Id'] = $c.session }
    $r = HttpReq 'POST' $c.url $h (ToJsonLine $obj) $c.timeout 2000000
    if ($null -eq $r) { throw 'baglanti kurulamadi' }
    return $r
}
function McpHttpRequest($c, [string]$method, $params) {
    $c.id = $c.id + 1
    $rid = $c.id
    if ($null -eq $params) { $params = [ordered]@{} }
    $r = McpHttpPost $c ([ordered]@{ jsonrpc = '2.0'; id = $rid; method = $method; params = $params })
    $status = [int]$r['status']
    if (($status -eq 401) -or ($status -eq 403)) { throw ('HTTP {0} - kimlik dogrulama gerekli' -f $status) }
    if ($status -ge 400) { throw ('HTTP {0} {1}' -f $status, (Cut $r['body'] 200)) }
    $sid = $r['headers']['mcp-session-id']
    if ($sid) { $c.session = [string]$sid }
    $body = ([string]$r['body']).Trim()
    $msgs = (NewList)
    if ($body.StartsWith('{') -or $body.StartsWith('[')) {
        $m = ParseJson $body
        if (IsL $m) { foreach ($x in $m) { [void]$msgs.Add($x) } } else { [void]$msgs.Add($m) }
    } else {
        foreach ($line in ($body -split "\r?\n")) {
            if ($line.StartsWith('data:')) { $j = ParseJson $line.Substring(5).Trim(); if ($null -ne $j) { [void]$msgs.Add($j) } }
        }
    }
    foreach ($m in $msgs) {
        if ((IsD $m) -and (Has $m 'id') -and ([string]$m['id'] -eq [string]$rid)) {
            if (Has $m 'error') { throw (Cut (ToJsonLine $m['error']) 300) }
            return (G $m 'result')
        }
    }
    throw ('no response for id {0}' -f $rid)
}
function McpRequest($c, [string]$method, $params = $null) {
    if ($c.kind -eq 'stdio') { return (McpStdioRequest $c $method $params) }
    return (McpHttpRequest $c $method $params)
}
function McpCollect($c, [string]$method, [string]$key) {
    $items = (NewList)
    $cursor = $null
    for ($i = 0; $i -lt 20; $i++) {
        $params = [ordered]@{}
        if (Truthy $cursor) { $params['cursor'] = $cursor }
        $r = McpRequest $c $method $params
        if (IsD $r) { foreach ($x in (GLst $r $key)) { if ($null -ne $x) { [void]$items.Add($x) } } }
        $cursor = G $r 'nextCursor'
        if (-not (Truthy $cursor)) { break }
    }
    return ,$items
}
function EnumerateServer($server, [double]$timeoutSec) {
    $result = [ordered]@{ ok = $false }
    $c = $null
    try {
        if (([string](G $server 'transport') -eq 'stdio') -and (Truthy (G $server 'command'))) { $c = McpStdioOpen $server $timeoutSec }
        elseif (Truthy (G $server 'url')) {
            if (([string](G $server 'transport') -eq 'sse') -or ((PyS $server['url']).TrimEnd('/').EndsWith('/sse'))) {
                $result['error'] = 'Eski SSE transport; otomatik envanter desteklenmiyor (Streamable HTTP gerekir)'
                return $result
            }
            $hh = [ordered]@{}
            $src = G $server 'headers'
            if (IsD $src) { foreach ($k in @($src.get_Keys())) { $hh[[string]$k] = (ExpandRefs $src[$k]) } }
            $c = @{ kind = 'http'; url = (PyS $server['url']); headers = $hh; timeout = $timeoutSec; session = $null; id = 0 }
        }
        else { $result['error'] = 'transport belirlenemedi'; return $result }

        $init = McpRequest $c 'initialize' ([ordered]@{ protocolVersion = '2025-06-18'; capabilities = [ordered]@{}; clientInfo = [ordered]@{ name = 'mcp-discovery-audit'; version = '1.1.1' } })
        $note = ToJsonLine ([ordered]@{ jsonrpc = '2.0'; method = 'notifications/initialized'; params = [ordered]@{} })
        try { if ($c.kind -eq 'stdio') { McpSendLine $c $note } else { [void](McpHttpPost $c ([ordered]@{ jsonrpc = '2.0'; method = 'notifications/initialized'; params = [ordered]@{} })) } } catch { }
        $result['server_info'] = G $init 'serverInfo'
        $result['protocol_version'] = G $init 'protocolVersion'
        $result['declared_capabilities'] = G $init 'capabilities'
        if (IsD $init) { $ins = G $init 'instructions'; if (-not (Truthy $ins)) { $ins = '' }; $result['instructions'] = Cut $ins 2000 } else { $result['instructions'] = $null }
        $caps = G $init 'capabilities'
        $tools = (NewList); $resources = (NewList); $templates = (NewList); $prompts = (NewList)
        try { $tools = McpCollect $c 'tools/list' 'tools' } catch { $result['tools_error'] = Cut ([string]$_.Exception.Message) 200 }
        if (Has $caps 'resources') {
            try { $resources = McpCollect $c 'resources/list' 'resources' } catch { $result['resources_error'] = Cut ([string]$_.Exception.Message) 200 }
            try { $templates = McpCollect $c 'resources/templates/list' 'resourceTemplates' } catch { }
        }
        if (Has $caps 'prompts') {
            try { $prompts = McpCollect $c 'prompts/list' 'prompts' } catch { $result['prompts_error'] = Cut ([string]$_.Exception.Message) 200 }
        }
        $tl = (NewList)
        foreach ($t in $tools) {
            if (-not (IsD $t)) { continue }
            $d = G $t 'description'
            if (-not (Truthy $d)) { $d = '' }
            [void]$tl.Add([ordered]@{ name = (G $t 'name'); description = (Cut $d 500); input_schema_keys = (KeysOf (G (G $t 'inputSchema') 'properties')); annotations = (G $t 'annotations') })
        }
        $result['tools'] = $tl
        $rl = (NewList)
        foreach ($r in $resources) { if (IsD $r) { [void]$rl.Add([ordered]@{ uri = (G $r 'uri'); name = (G $r 'name'); mimeType = (G $r 'mimeType') }) } }
        $result['resources'] = $rl
        $rt = (NewList)
        foreach ($r in $templates) { if (IsD $r) { [void]$rt.Add([ordered]@{ uriTemplate = (G $r 'uriTemplate'); name = (G $r 'name') }) } }
        $result['resource_templates'] = $rt
        $pl = (NewList)
        foreach ($p in $prompts) {
            if (-not (IsD $p)) { continue }
            $d = G $p 'description'
            if (-not (Truthy $d)) { $d = '' }
            $al = (NewList)
            foreach ($a in (GLst $p 'arguments')) { if (IsD $a) { [void]$al.Add((G $a 'name')) } }
            [void]$pl.Add([ordered]@{ name = (G $p 'name'); description = (Cut $d 300); arguments = $al })
        }
        $result['prompts'] = $pl
        $result['ok'] = $true
    } catch {
        $result['error'] = Cut ([string]$_.Exception.Message) 400
    } finally {
        if ($null -ne $c) {
            if ($c.kind -eq 'stdio') {
                try { $c.proc.StandardInput.Close() } catch { }
                try { if (-not $c.proc.WaitForExit(1500)) { $c.proc.Kill() } } catch { }
            } elseif ($c.session) {
                $dh = [ordered]@{}
                foreach ($k in @($c.headers.get_Keys())) { $dh[$k] = $c.headers[$k] }
                $dh['Mcp-Session-Id'] = $c.session
                [void](HttpReq 'DELETE' $c.url $dh $null 3 0)
            }
        }
    }
    return $result
}

function McpScanProjects([string]$h) {
    $found = (NewList)
    foreach ($node in (ProjTree $h)) {
        foreach ($pc in $PROJECT_CONFIG_NAMES) {
            $cand = JP $node.dir $pc[0]
            if (IsFile $cand) { [void]$found.Add(@($pc[2], $cand, $pc[1])) }
        }
    }
    return ,$found
}
function CountBy($items, [string]$key) {
    $o = [ordered]@{}
    foreach ($i in $items) {
        $v = PyS (G $i $key)
        if ($o.Contains($v)) { $o[$v] = [int]$o[$v] + 1 } else { $o[$v] = 1 }
    }
    return $o
}
function RunMcp($userHomes) {
    $t0 = Get-Date
    $configFiles = (NewList)
    $servers = (NewList)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]
        $h = [string]$uh[1]
        $cands = (NewList)
        $locs = $MCP_LOCS_UNIX
        if ($script:IsWin) { $locs = $MCP_LOCS_WIN }
        foreach ($l in $locs) { [void]$cands.Add(@($l[0], (JP $h $l[1]), $l[2])) }
        if ($ScanProjects) { foreach ($x in (McpScanProjects $h)) { [void]$cands.Add($x) } }
        foreach ($cd in $cands) {
            foreach ($path in (Glob ([string]$cd[1]))) {
                if ((-not (IsFile $path)) -or (-not $seen.Add($path))) { continue }
                $res = ParseConfigFile $path ([string]$cd[0]) ([string]$cd[2])
                $rec = $res[1]
                $rec['user'] = $user
                [void]$configFiles.Add($rec)
                foreach ($s in $res[0]) {
                    $s['user'] = $user
                    $s['secret_findings'] = ScanServerForSecrets $s
                    [void]$servers.Add($s)
                }
            }
        }
    }
    $procs = FindMcpProcesses $servers
    $mcpPids = @{}
    foreach ($p in $procs) { if (Truthy $p['pid']) { $mcpPids[[string]$p['pid']] = $true } }
    $portsOut = (NewList)
    foreach ($p0 in (ListPorts)) {
        $p = [ordered]@{}
        foreach ($k in @($p0.get_Keys())) { $p[$k] = $p0[$k] }
        $p['owned_by_mcp_process'] = (($null -ne $p['pid']) -and $mcpPids.ContainsKey([string]$p['pid']))
        $p['exposed_externally'] = (IsWildAddr $p['addr'])
        if ($Probe -and (-not (InList @(0, 22, 53, 135, 139, 445, 3389, 5900) $p['port']))) {
            $hostName = [string]$p['addr']
            if ((IsWildAddr $hostName) -or ($hostName -eq '127.0.0.1') -or ($hostName -eq '::1')) { $hostName = '127.0.0.1' }
            elseif ($hostName.Contains(':') -and (-not $hostName.StartsWith('['))) { $hostName = '[' + $hostName + ']' }
            $pr = ProbeHttpMcp $hostName ([int]$p['port'])
            if ($null -ne $pr) { $p['mcp_probe'] = $pr }
        }
        if ($p['owned_by_mcp_process'] -or (Has $p 'mcp_probe')) { [void]$portsOut.Add($p) }
    }
    if ($Enumerate) {
        foreach ($s in $servers) {
            if (Truthy $s['disabled']) { $s['capabilities'] = [ordered]@{ ok = $false; error = 'devre disi; atlandi' }; continue }
            if ($EnumerateFilter -and (-not (RxIs ([string]$s['name']) $EnumerateFilter))) { continue }
            Log ('    -> {0} ({1})' -f $s['name'], $s['transport'])
            $s['capabilities'] = EnumerateServer $s $Timeout
        }
    }
    $byLevel = [ordered]@{}
    $totalSecrets = 0; $enabled = 0; $remote = 0
    foreach ($s in $servers) {
        $s['assessment'] = AssessServer $s
        [void](SanitizeServer $s)
        $lv = [string]$s['assessment']['level']
        if ($byLevel.Contains($lv)) { $byLevel[$lv] = [int]$byLevel[$lv] + 1 } else { $byLevel[$lv] = 1 }
        foreach ($sf in $s['secret_findings']) { if ([string]$sf['severity'] -eq 'high') { $totalSecrets++ } }
        if (-not (Truthy $s['disabled'])) { $enabled++ }
        if ((Truthy $s['url']) -and (-not (RxIs (PyS $s['url']) $RX['LOCAL_HOST']))) { $remote++ }
    }
    $rawSecrets = 0; $wr = 0
    foreach ($c in $configFiles) {
        if (Has $c 'raw_text_findings') { $rawSecrets += $c['raw_text_findings'].Count }
        if (Truthy (G $c 'world_readable')) { $wr++ }
    }
    $summary = [ordered]@{
        config_files = $configFiles.Count; servers_total = $servers.Count; servers_enabled = $enabled
        servers_by_transport = (CountBy $servers 'transport'); servers_by_client = (CountBy $servers 'client'); servers_by_risk = $byLevel
        literal_secrets_high = $totalSecrets; raw_text_secret_hits = $rawSecrets; remote_servers = $remote
        mcp_processes_running = $procs.Count; mcp_ports = $portsOut.Count; world_readable_configs = $wr
        duration_sec = [Math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
    }
    return [ordered]@{ config_files = $configFiles; servers = $servers; processes = $procs; listening_ports = $portsOut; summary = $summary }
}

# =========================================================================== #
# Bolum 1: Kurulu araclar
# =========================================================================== #
function ToolFinding($approved, [string]$name, [string]$comp, [string]$path, $ver, [string]$user = '') {
    $v = ''
    if (Truthy $ver) { $v = PyS $ver }
    $ev = PF '{0} {1} @ {2}' $name $v $path
    $isShadow = $false
    if ($null -ne $approved) {
        $nl = $name.ToLowerInvariant()
        $isShadow = (-not (InList $approved $nl))
        if ($isShadow) { foreach ($a in $approved) { if ($nl.Contains([string]$a)) { $isShadow = $false; break } } }
    }
    if ($isShadow) { AddF 'SHADOW_AI_UNAPPROVED' $ev $user $path $comp } else { AddF 'TOOL_PRESENT' $ev $user $path $comp }
}
function CollectTools($userHomes, $approved) {
    $out = [ordered]@{ cli = (NewList); npm_global = (NewList); pip = (NewList); desktop_apps = (NewList); ide_extensions = (NewList); jetbrains_plugins = (NewList) }

    # CLI'lar (mevcut kullanici PATH'i)
    foreach ($ent in $AI_CLI) {
        $name = [string]$ent[0]
        foreach ($b in $ent[1]) {
            $p = Which ([string]$b)
            if ($p) {
                $ver = $null
                # otonom agent'lar surum icin bile calistirilmaz
                if (($name -ne 'Open Interpreter') -and ($name -ne 'OpenClaw')) { $ver = VersionOf $p }
                [void]$out['cli'].Add([ordered]@{ name = $name; binary = [string]$b; path = $p; version = $ver })
                break
            }
        }
    }
    # npm global
    $npm = Which 'npm'
    if ($npm) {
        $data = ParseJson (RunCmd $npm @('ls', '-g', '--depth=0', '--json') 40)
        $deps = G $data 'dependencies'
        if (IsD $deps) {
            foreach ($pkg in @($deps.get_Keys())) {
                if (RxIs $pkg $RX['AI_PKG']) { [void]$out['npm_global'].Add([ordered]@{ package = [string]$pkg; version = (G $deps[$pkg] 'version') }) }
            }
        }
    }
    # pip / pipx / uv
    $py = $null
    foreach ($cand in @('python', 'python3', 'py')) {
        $w = Which $cand
        if (-not $w) { continue }
        # Microsoft Store takma adi (0 baytlik WindowsApps\python.exe) gercek bir yorumlayici degildir
        $isStub = $false
        try { if ($w.ToLowerInvariant().Contains('\windowsapps\') -and ((New-Object System.IO.FileInfo($w)).Length -eq 0)) { $isStub = $true } } catch { }
        if (-not $isStub) { $py = $w; break }
    }
    if ($py) {
        $data = ParseJson (RunCmd $py @('-m', 'pip', 'list', '--format=json', '--disable-pip-version-check') 60)
        if (IsL $data) {
            $seenPip = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($d in $data) {
                $nm = [string](G $d 'name')
                if ($nm -and (RxIs $nm $RX['AI_PKG']) -and $seenPip.Add($nm + '|' + [string](G $d 'version'))) {
                    [void]$out['pip'].Add([ordered]@{ package = $nm; version = (G $d 'version'); python = $py })
                }
            }
        }
    }
    if (Which 'pipx') {
        $data = ParseJson (RunCmd 'pipx' @('list', '--json') 30)
        $venvs = G $data 'venvs'
        if (IsD $venvs) {
            foreach ($nm in @($venvs.get_Keys())) {
                if (RxIs $nm $RX['AI_PKG']) {
                    [void]$out['pip'].Add([ordered]@{ package = [string]$nm; version = (G (G (G $venvs[$nm] 'metadata') 'main_package') 'package_version'); python = 'pipx' })
                }
            }
        }
    }
    if (Which 'uv') {
        foreach ($line in ((RunCmd 'uv' @('tool', 'list') 20) -split "\r?\n")) {
            if ($line -and (-not $line.StartsWith('-')) -and (RxIs $line $RX['AI_PKG'])) {
                $parts = @($line.Trim() -split '\s+')
                $v = $null
                if ($parts.Count -gt 1) { $v = $parts[1].Trim('v') }
                [void]$out['pip'].Add([ordered]@{ package = $parts[0]; version = $v; python = 'uv-tool' })
            }
        }
    }

    # Masaustu uygulamalari
    if ($script:IsWin) {
        $roots = (NewList)
        $pf = $env:ProgramFiles
        if (-not $pf) { $pf = 'C:\Program Files' }
        $pf86 = ${env:ProgramFiles(x86)}
        if (-not $pf86) { $pf86 = 'C:\Program Files (x86)' }
        [void]$roots.Add($pf); [void]$roots.Add($pf86)
        foreach ($uh in $userHomes) { $loc = LocalAD ([string]$uh[1]); [void]$roots.Add((JP $loc 'Programs')); [void]$roots.Add($loc) }
        foreach ($base in $roots) {
            foreach ($app in $DESKTOP_APPS_WIN) {
                $p = JP $base $app
                if (IsDir $p) { [void]$out['desktop_apps'].Add([ordered]@{ name = [string]$app; path = $p; version = $null }) }
            }
        }
        foreach ($pkg in @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { RxIs ([string]$_.Name) ('(?i)' + $RX['APPX']) })) {
            if ($null -eq $pkg) { continue }
            [void]$out['desktop_apps'].Add([ordered]@{ name = [string]$pkg.Name; path = ('appx:' + [string]$pkg.PackageFullName); version = [string]$pkg.Version })
        }
        # Uninstall kaydi
        $seenApp = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($a in $out['desktop_apps']) { [void]$seenApp.Add(([string]$a['name'] + '|' + [string]$a['path'] + '|' + [string]$a['version'])) }
        $unKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
        foreach ($it in @(Get-ItemProperty -Path $unKeys -ErrorAction SilentlyContinue)) {
            if ($null -eq $it) { continue }
            $dn = [string]$it.DisplayName
            if ((-not $dn) -or (-not (RxIs $dn '(?i)Claude|ChatGPT|Cursor|Windsurf|Ollama|LM Studio|Jan|GPT4All|Perplexity|Comet|Copilot|Kiro|Trae|Antigravity|AnythingLLM|Msty|Cherry|Granola|Krisp'))) { continue }
            $il = [string]$it.InstallLocation
            if (-not $il) { $il = 'registry' }
            $dv = $null
            if ($null -ne $it.DisplayVersion) { $dv = [string]$it.DisplayVersion }
            if ($seenApp.Add($dn + '|' + $il + '|' + [string]$dv)) { [void]$out['desktop_apps'].Add([ordered]@{ name = $dn; path = $il; version = $dv }) }
        }
    } else {
        foreach ($uh in $userHomes) {
            foreach ($d in (Concat (Glob (JP ([string]$uh[1]) '.local/share/applications/*.desktop')) (Glob '/usr/share/applications/*.desktop'))) {
                $txt = SafeRead $d 20000
                $m = RxM $txt '(?m)^Name=(.+)$'
                if ($m.Success -and (RxIs $m.Groups[1].Value $RX['AI_EXT']) -and (-not (RxIs $m.Groups[1].Value '(?i)^(mail|paint|air|rain)'))) {
                    [void]$out['desktop_apps'].Add([ordered]@{ name = $m.Groups[1].Value.Trim(); path = $d; version = $null })
                }
            }
        }
    }

    # IDE eklentileri
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        foreach ($d in @('.vscode', '.vscode-insiders', '.vscode-server', '.vscode-oss', '.cursor', '.cursor-server', '.windsurf', '.windsurf-server', '.trae', '.kiro', '.antigravity', '.positron', '.theia')) {
            $root = JP $h $d 'extensions'
            if (-not (IsDir $root)) { continue }
            foreach ($pj in (Glob (JP $root '*/package.json'))) {
                $data = ParseJson (SafeRead $pj 300000)
                if (-not (IsD $data)) { continue }
                $pub = '?'; if (Has $data 'publisher') { $pub = PyS $data['publisher'] }
                $nm = '?'; if (Has $data 'name') { $nm = PyS $data['name'] }
                $ident = $pub + '.' + $nm
                $dn = ''; if (Truthy (G $data 'displayName')) { $dn = PyS $data['displayName'] }
                $desc = ''; if (Truthy (G $data 'description')) { $desc = Cut (PyS $data['description']) 200 }
                if (RxIs ($ident + ' ' + $dn + ' ' + $desc) $RX['AI_EXT']) {
                    [void]$out['ide_extensions'].Add([ordered]@{ user = $user; ide = $d; id = $ident; display_name = $dn; version = (G $data 'version'); path = (DirName $pj) })
                }
            }
        }
        # JetBrains
        $jbPattern = JP $h '.local/share/JetBrains/*/plugins'
        if ($script:IsWin) { $jbPattern = JP (Roam $h) 'JetBrains/*/plugins' }
        foreach ($root in (Glob $jbPattern)) {
            if (-not (IsDir $root)) { continue }
            try {
                foreach ($e in [System.IO.Directory]::GetFileSystemEntries($root)) {
                    $d = BaseName $e
                    if (RxIs $d $RX['AI_EXT']) { [void]$out['jetbrains_plugins'].Add([ordered]@{ user = $user; ide = (BaseName (DirName $root)); plugin = $d; path = $e }) }
                }
            } catch { }
        }
    }

    foreach ($c in $out['cli']) { ToolFinding $approved $c['name'] 'cli' $c['path'] $c['version'] }
    foreach ($a in $out['desktop_apps']) { ToolFinding $approved (PyS $a['name']) 'desktop' (PyS $a['path']) $a['version'] }
    foreach ($e in $out['ide_extensions']) {
        $nm = [string]$e['display_name']
        if (-not $nm) { $nm = [string]$e['id'] }
        ToolFinding $approved $nm ('ide-extension:' + [string]$e['ide']) $e['path'] $e['version'] $e['user']
    }
    foreach ($p in $out['npm_global']) { ToolFinding $approved $p['package'] 'npm-global' 'npm' $p['version'] }
    Log (PF '    tools: cli={0} desktop={1} ide-ext={2} npm={3} pip={4}' $out['cli'].Count $out['desktop_apps'].Count $out['ide_extensions'].Count $out['npm_global'].Count $out['pip'].Count)
    return $out
}

# =========================================================================== #
# Bolum 2: Tarayici
# =========================================================================== #
function BrowserRoots([string]$h) {
    $r = (NewList)
    if ($script:IsWin) {
        $local = LocalAD $h
        [void]$r.Add(@('Chrome', (JP $local 'Google/Chrome/User Data'))); [void]$r.Add(@('Edge', (JP $local 'Microsoft/Edge/User Data')))
        [void]$r.Add(@('Brave', (JP $local 'BraveSoftware/Brave-Browser/User Data'))); [void]$r.Add(@('Chromium', (JP $local 'Chromium/User Data')))
        [void]$r.Add(@('Vivaldi', (JP $local 'Vivaldi/User Data'))); [void]$r.Add(@('Opera', (JP (Roam $h) 'Opera Software/Opera Stable')))
        [void]$r.Add(@('Comet', (JP $local 'Perplexity/Comet/User Data'))); [void]$r.Add(@('Atlas', (JP $local 'OpenAI/Atlas/User Data')))
    } else {
        $cfg = JP $h '.config'
        [void]$r.Add(@('Chrome', (JP $cfg 'google-chrome'))); [void]$r.Add(@('Edge', (JP $cfg 'microsoft-edge'))); [void]$r.Add(@('Brave', (JP $cfg 'BraveSoftware/Brave-Browser')))
        [void]$r.Add(@('Chromium', (JP $cfg 'chromium'))); [void]$r.Add(@('Vivaldi', (JP $cfg 'vivaldi')))
    }
    $o = (NewList)
    foreach ($x in $r) { if (IsDir ([string]$x[1])) { [void]$o.Add($x) } }
    return ,$o
}
function ExtName([string]$extDir, $manifest) {
    $name = ''
    if (Truthy (G $manifest 'name')) { $name = PyS $manifest['name'] }
    if ($name.StartsWith('__MSG_')) {
        $key = $name.Substring(6).TrimEnd('_')
        $loc = G $manifest 'default_locale'
        if (-not (Truthy $loc)) { $loc = 'en' }
        foreach ($cand in @([string]$loc, 'en', 'en_US', 'en_GB')) {
            $data = ParseJson (SafeRead (JP $extDir '_locales' $cand 'messages.json') 500000)
            if (IsD $data) {
                foreach ($k in @($data.get_Keys())) {
                    if (([string]$k).ToLowerInvariant() -eq $key.ToLowerInvariant() -and (IsD $data[$k])) {
                        $msg = G $data[$k] 'message'
                        if (Truthy $msg) { return (PyS $msg) }
                        return $name
                    }
                }
            }
        }
    }
    return $name
}
function CollectBrowser($userHomes) {
    $out = [ordered]@{ extensions = (NewList); native_messaging_hosts = (NewList); firefox_addons = (NewList) }
    $seenNm = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        foreach ($br in (BrowserRoots $h)) {
            $bname = [string]$br[0]; $root = [string]$br[1]
            foreach ($mf in (Concat (Glob (JP $root '*/Extensions/*/*/manifest.json')) (Glob (JP $root 'Extensions/*/*/manifest.json')))) {
                $data = ParseJson (SafeRead $mf 300000)
                if (-not (IsD $data)) { continue }
                $ed = DirName $mf
                $name = ExtName $ed $data
                $desc = ''
                if (Truthy (G $data 'description')) { $desc = PyS $data['description'] }
                if ($desc.StartsWith('__MSG_')) { $desc = '' }
                if (-not (RxIs ($name + ' ' + $desc) $RX['AI_EXT'])) { continue }
                $perms = (NewList)
                foreach ($p in (GLst $data 'permissions')) { if (($p -is [string]) -or ($p -is [int]) -or ($p -is [long])) { [void]$perms.Add((PyS $p)) } }
                $hosts = (NewList)
                foreach ($p in (GLst $data 'host_permissions')) { [void]$hosts.Add((PyS $p)) }
                foreach ($p in $perms) { if ($p.Contains('://') -or ($p -eq '<all_urls>')) { [void]$hosts.Add($p) } }
                $csHosts = (NewList)
                foreach ($cs in (GLst $data 'content_scripts')) { foreach ($m in (GLst $cs 'matches')) { [void]$csHosts.Add((PyS $m)) } }
                $highSet = (NewList)
                foreach ($p in $perms) { if ((InList $HIGH_PERMS $p) -and (-not (InList $highSet $p))) { [void]$highSet.Add($p) } }
                $high = SortedL $highSet
                $allUrls = $false
                foreach ($x in (Concat $hosts $csHosts)) { if (InList @('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*') $x) { $allUrls = $true; break } }
                $extId = BaseName (DirName $ed)
                $profDir = DirName (DirName (DirName $ed))
                $prof = '.'
                if ($profDir.TrimEnd('\', '/').Length -gt $root.TrimEnd('\', '/').Length) { $prof = $profDir.Substring($root.TrimEnd('\', '/').Length).TrimStart('\', '/') }
                [void]$out['extensions'].Add([ordered]@{ user = $user; browser = $bname; profile = $prof; id = $extId; name = $name; version = (G $data 'version')
                        manifest_version = (G $data 'manifest_version'); permissions = $perms; host_permissions = $hosts; all_urls = $allUrls; high_permissions = $high
                        native_messaging = (InList $perms 'nativeMessaging'); path = $ed })
                $ev = PF '{0} [{1}] {2} v{3} perms={4} all_urls={5}' $bname $extId $name (G $data 'version') ($high -join ',') $allUrls
                $risky = $false
                foreach ($x in $high) { if (InList @('scripting', 'debugger', 'nativeMessaging', 'webRequest', 'tabs', 'cookies', 'desktopCapture') $x) { $risky = $true; break } }
                if ($allUrls -and $risky) { AddF 'EXT_AI_HIGH_PERMS' $ev $user $ed ('browser-ext:' + $bname) } else { AddF 'EXT_AI_PRESENT' $ev $user $ed ('browser-ext:' + $bname) }
            }
            # Native messaging hosts
            $nmDirs = (NewList)
            [void]$nmDirs.Add((JP $root 'NativeMessagingHosts'))
            if (-not $script:IsWin) { foreach ($x in @('/etc/opt/chrome/native-messaging-hosts', '/etc/chromium/native-messaging-hosts', '/etc/opt/edge/native-messaging-hosts')) { [void]$nmDirs.Add($x) } }
            foreach ($nd in $nmDirs) {
                foreach ($jf in (Glob (JP $nd '*.json'))) {
                    $data = ParseJson (SafeRead $jf 50000)
                    if (-not (IsD $data)) { continue }
                    $rec = [ordered]@{ user = $user; browser = $bname; name = (G $data 'name'); path_to_binary = (G $data 'path'); allowed_origins = (G $data 'allowed_origins'); file = $jf }
                    if ($seenNm.Add((ToJsonLine $rec))) {
                        [void]$out['native_messaging_hosts'].Add($rec)
                        $dsc = ''
                        if (Has $data 'description') { $dsc = PyS $data['description'] }
                        if (RxIs ((PyS (G $data 'name')) + ' ' + $dsc + ' ' + (PyS (G $data 'path'))) $RX['AI_EXT']) {
                            AddF 'NATIVE_HOST_AI' (PF '{0} -> {1}' (G $data 'name') (G $data 'path')) $user $jf ('native-host:' + $bname)
                        }
                    }
                }
            }
        }
        # Firefox
        $ff = (NewList)
        if ($script:IsWin) { foreach ($x in (Glob (JP (Roam $h) 'Mozilla/Firefox/Profiles/*/extensions.json'))) { [void]$ff.Add($x) } }
        else {
            foreach ($x in (Glob (JP $h '.mozilla/firefox/*/extensions.json'))) { [void]$ff.Add($x) }
            foreach ($x in (Glob (JP $h 'snap/firefox/common/.mozilla/firefox/*/extensions.json'))) { [void]$ff.Add($x) }
        }
        foreach ($ej in $ff) {
            $data = ParseJson (SafeRead $ej 5000000)
            foreach ($a in (GLst $data 'addons')) {
                if (-not (IsD $a)) { continue }
                $dl = GD $a 'defaultLocale'
                $nm = ''
                if (Truthy (G $dl 'name')) { $nm = PyS $dl['name'] } elseif (Truthy (G $a 'id')) { $nm = PyS $a['id'] }
                $dsc = ''
                if (Truthy (G $dl 'description')) { $dsc = PyS $dl['description'] }
                if (([string](G $a 'type') -eq 'extension') -and (RxIs ($nm + ' ' + $dsc) $RX['AI_EXT'])) {
                    $up = GD $a 'userPermissions'
                    [void]$out['firefox_addons'].Add([ordered]@{ user = $user; browser = 'Firefox'; id = (G $a 'id'); name = $nm; version = (G $a 'version'); active = (G $a 'active')
                            permissions = (G $up 'permissions'); origins = (G $up 'origins'); path = $ej })
                    AddF 'EXT_AI_PRESENT' (PF 'Firefox {0} v{1} origins={2}' $nm (G $a 'version') (G $up 'origins')) $user $ej 'browser-ext:Firefox'
                }
            }
        }
    }
    # Windows: registry'deki native messaging host'lar
    if ($script:IsWin) {
        foreach ($hive in @('HKCU', 'HKLM')) {
            foreach ($br in @('Google\Chrome', 'Microsoft\Edge', 'Chromium', 'BraveSoftware\Brave-Browser')) {
                foreach ($k in @(Get-ChildItem -Path ('{0}:\Software\{1}\NativeMessagingHosts' -f $hive, $br) -ErrorAction SilentlyContinue)) {
                    if ($null -eq $k) { continue }
                    $n = [string]$k.PSChildName
                    $fpath = ([string]$k.GetValue('')).Trim()
                    $data = $null
                    if (IsFile $fpath) { $data = ParseJson (SafeRead $fpath 50000) }
                    [void]$out['native_messaging_hosts'].Add([ordered]@{ user = $hive; browser = $br; name = $n; path_to_binary = (G $data 'path'); allowed_origins = (G $data 'allowed_origins'); file = $fpath })
                    if (RxIs ($n + ' ' + (PyS (G $data 'path'))) $RX['AI_EXT']) { AddF 'NATIVE_HOST_AI' (PF '{0} -> {1}' $n (G $data 'path')) $hive $fpath ('native-host:' + $br) }
                }
            }
        }
    }
    Log (PF '    browser: ext={0} native-hosts={1} firefox={2}' $out['extensions'].Count $out['native_messaging_hosts'].Count $out['firefox_addons'].Count)
    return $out
}

# =========================================================================== #
# Bolum 3: Agent posture
# =========================================================================== #
function CheckEndpoint($envd, $allowHosts, [string]$user, [string]$path, [string]$comp) {
    if (-not (IsD $envd)) { return }
    foreach ($k in @($envd.get_Keys())) {
        $v = $envd[$k]
        $ku = ([string]$k).ToUpperInvariant()
        if ((InList $ENDPOINT_VARS $ku) -and (Truthy $v)) {
            $sv = PyS $v
            if (($ku -eq 'HTTPS_PROXY') -or ($ku -eq 'HTTP_PROXY')) { continue }
            $allowed = $false
            foreach ($a in $allowHosts) { if ($a -and $sv.Contains([string]$a)) { $allowed = $true; break } }
            if ($allowed) { continue }
            if (RxIs $sv '(?i)^(https?://)?(api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com)') { continue }
            $shown = $sv
            if ($ku.Contains('TOKEN')) { $shown = Mask $sv 24 }
            AddF 'AGENT_CUSTOM_ENDPOINT' (PF '{0}={1}' $k $shown) $user $path $comp
        }
    }
}
function AccountDomainCheck($email, $corp, [string]$user, [string]$path, [string]$comp) {
    if ((-not (Truthy $email)) -or (-not (PyS $email).Contains('@'))) { return }
    $es = PyS $email
    $dom = $es.Substring($es.LastIndexOf('@') + 1).ToLowerInvariant()
    $masked = (Cut $es 2) + '***@' + $dom
    $bad = (InList $PERSONAL_DOMAINS $dom)
    if ((-not $bad) -and ($corp.Count -gt 0)) {
        $isCorp = $false
        foreach ($c in $corp) { if (($dom -eq [string]$c) -or $dom.EndsWith('.' + [string]$c)) { $isCorp = $true; break } }
        $bad = (-not $isCorp)
    }
    if ($bad) { AddF 'AGENT_PERSONAL_ACCOUNT' ('hesap: ' + $masked) $user $path $comp $null ([ordered]@{ account_domain = $dom }) }
}
function EmailDomain($email) {
    $s = PyS $email
    $i = $s.LastIndexOf('@')
    if ($i -ge 0) { $s = $s.Substring($i + 1) }
    if ($s) { return $s }
    return $null
}
function HooksFromSettings($settings) {
    # Claude Code hooks: {event: [{matcher, hooks:[{type:command, command}]}]} -> @(event, command) listesi
    $out = (NewList)
    $hk = G $settings 'hooks'
    if (IsD $hk) {
        foreach ($ev in @($hk.get_Keys())) {
            if (-not (IsL $hk[$ev])) { continue }
            foreach ($grp in $hk[$ev]) {
                if (-not (IsD $grp)) { continue }
                foreach ($hh in (GLst $grp 'hooks')) { if ((IsD $hh) -and (Truthy (G $hh 'command'))) { [void]$out.Add(@([string]$ev, (PyS $hh['command']))) } }
                if (Truthy (G $grp 'command')) { [void]$out.Add(@([string]$ev, (PyS $grp['command']))) }
            }
        }
    }
    return ,$out
}
function BroadAllow($list) {
    $o = (NewList)
    foreach ($a in (AsL $list)) { if (($a -is [string]) -and (RxIs $a.Trim() $RX['BROAD_ALLOW'])) { [void]$o.Add($a) } }
    return ,$o
}
function AnalyzeClaudeCode([string]$user, [string]$h, $settingsPaths, $corp, $allowHosts) {
    $rec = [ordered]@{ agent = 'Claude Code'; user = $user; settings = (NewList); hooks = (NewList); global = [ordered]@{} }
    $comp = 'Claude Code'
    foreach ($sp in $settingsPaths) {
        $data = ParseJson (SafeRead $sp)
        if (-not (IsD $data)) { continue }
        $perms = GD $data 'permissions'
        $mode = Or2 (G $perms 'defaultMode') (G $data 'defaultMode')
        $allow = Or2 (G $perms 'allow') (G $data 'allowedTools')
        if (-not (Truthy $allow)) { $allow = (NewList) }
        $deny = G $perms 'deny'
        if (-not (Truthy $deny)) { $deny = (NewList) }
        [void]$rec['settings'].Add([ordered]@{ path = $sp; defaultMode = $mode; allow = $allow; deny = $deny; enableAllProjectMcpServers = (G $data 'enableAllProjectMcpServers')
                apiKeyHelper = (G $data 'apiKeyHelper'); env_keys = (SortedL (KeysOf (G $data 'env'))); model = (G $data 'model')
                skipDangerousModePermissionPrompt = (G $data 'skipDangerousModePermissionPrompt') })
        if (InList @('bypassPermissions', 'dontAsk') (PyS $mode)) { AddF 'AGENT_BYPASS_PERMISSIONS' (PF 'defaultMode={0}' $mode) $user $sp $comp }
        $broad = BroadAllow $allow
        if ($broad.Count -gt 0) { AddF 'AGENT_BROAD_ALLOWLIST' ('allow: ' + ((Take $broad 12) -join ', ')) $user $sp $comp }
        if (Truthy (G $data 'enableAllProjectMcpServers')) { AddF 'AGENT_ALL_PROJECT_MCP' 'enableAllProjectMcpServers=true' $user $sp $comp }
        CheckEndpoint (G $data 'env') $allowHosts $user $sp $comp
        if (Truthy (G $data 'apiKeyHelper')) {
            if (-not (Has $rec 'notes')) { $rec['notes'] = (NewList) }
            [void]$rec['notes'].Add((PF 'apiKeyHelper komutu: {0}' $data['apiKeyHelper']))
            if (RxIs (PyS $data['apiKeyHelper']) $RX['SUSPICIOUS_CMD']) { AddF 'AGENT_HOOK_SUSPICIOUS' (PF 'apiKeyHelper: {0}' $data['apiKeyHelper']) $user $sp $comp }
        }
        foreach ($hk in (HooksFromSettings $data)) {
            [void]$rec['hooks'].Add([ordered]@{ event = $hk[0]; command = $hk[1]; path = $sp })
            if (RxIs $hk[1] $RX['SUSPICIOUS_CMD']) { AddF 'AGENT_HOOK_SUSPICIOUS' (PF '{0}: {1}' $hk[0] $hk[1]) $user $sp $comp }
            else { AddF 'AGENT_HOOK_PRESENT' (PF '{0}: {1}' $hk[0] (Cut $hk[1] 200)) $user $sp $comp }
        }
    }
    $gj = JP $h '.claude.json'
    $data = ParseJson (SafeRead $gj)
    if (IsD $data) {
        $g = $rec['global']
        $g['path'] = $gj
        $g['bypassPermissionsModeAccepted'] = G $data 'bypassPermissionsModeAccepted'
        $oa = GD $data 'oauthAccount'
        $g['account_domain'] = $null
        if (Truthy (G $oa 'emailAddress')) { $g['account_domain'] = EmailDomain $oa['emailAddress'] }
        $g['organization'] = G $oa 'organizationName'
        $g['installMethod'] = G $data 'installMethod'
        $g['autoUpdates'] = G $data 'autoUpdates'
        $projects = GD $data 'projects'
        $trusted = (NewList)
        foreach ($p in @($projects.get_Keys())) { if ((IsD $projects[$p]) -and (Truthy (G $projects[$p] 'hasTrustDialogAccepted'))) { [void]$trusted.Add([string]$p) } }
        $g['projects_total'] = DCount $projects
        $g['projects_trusted'] = $trusted
        $g['custom_api_keys_approved'] = (GLst (G $data 'customApiKeyResponses') 'approved').Count
        if (Truthy (G $data 'bypassPermissionsModeAccepted')) { AddF 'AGENT_BYPASS_PERMISSIONS' 'bypassPermissionsModeAccepted=true (--dangerously-skip-permissions kullanilmis)' $user $gj $comp }
        if ($trusted.Count -gt 0) { AddF 'AGENT_TRUSTED_PROJECTS' (PF '{0} proje: {1}' $trusted.Count ((Take $trusted 8) -join '; ')) $user $gj $comp }
        AccountDomainCheck (G $oa 'emailAddress') $corp $user $gj $comp
        foreach ($p in @($projects.get_Keys())) {
            if (IsD $projects[$p]) {
                $broad = BroadAllow (G $projects[$p] 'allowedTools')
                if ($broad.Count -gt 0) { AddF 'AGENT_BROAD_ALLOWLIST' (PF 'proje {0} allowedTools: {1}' $p ((Take $broad 10) -join ', ')) $user $gj $comp }
            }
        }
    }
    return $rec
}
function B64UrlDecode([string]$s) {
    $t = $s.Replace('-', '+').Replace('_', '/')
    while (($t.Length % 4) -ne 0) { $t += '=' }
    return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($t))
}
function AnalyzeCodex([string]$user, [string]$h, $paths, $corp, $allowHosts) {
    $rec = [ordered]@{ agent = 'OpenAI Codex CLI'; user = $user; configs = (NewList) }
    foreach ($cp in $paths) {
        $data = ParseToml (SafeRead $cp)
        if (-not (IsD $data)) { continue }
        $tp = (NewList)
        $prj = GD $data 'projects'
        foreach ($p in @($prj.get_Keys())) { if ((IsD $prj[$p]) -and ([string](G $prj[$p] 'trust_level') -eq 'trusted')) { [void]$tp.Add([string]$p) } }
        $c = [ordered]@{ path = $cp; approval_policy = (G $data 'approval_policy'); sandbox_mode = (G $data 'sandbox_mode'); model = (G $data 'model')
            model_provider = (G $data 'model_provider'); providers = [ordered]@{}; notify = (G $data 'notify'); trusted_projects = $tp }
        $mp = GD $data 'model_providers'
        foreach ($name in @($mp.get_Keys())) {
            $prov = $mp[$name]
            if (-not (IsD $prov)) { continue }
            $bu = G $prov 'base_url'
            $c['providers'][[string]$name] = $bu
            if (Truthy $bu) {
                $bs = PyS $bu
                $allowed = $false
                foreach ($a in $allowHosts) { if ($a -and $bs.Contains([string]$a)) { $allowed = $true; break } }
                if ((-not (RxIs $bs '(?i)api\.openai\.com')) -and (-not $allowed)) { AddF 'AGENT_CUSTOM_ENDPOINT' (PF 'model_providers.{0}.base_url={1}' $name $bu) $user $cp 'Codex CLI' }
            }
        }
        [void]$rec['configs'].Add($c)
        if ((PyS $c['approval_policy']) -eq 'never') { AddF 'AGENT_BYPASS_PERMISSIONS' 'approval_policy=never' $user $cp 'Codex CLI' }
        if ((PyS $c['sandbox_mode']) -eq 'danger-full-access') { AddF 'AGENT_SANDBOX_DISABLED' 'sandbox_mode=danger-full-access' $user $cp 'Codex CLI' }
        if (Truthy $c['notify']) {
            $cmd = PyS $c['notify']
            if (IsL $c['notify']) { $nl = (NewList); foreach ($x in $c['notify']) { [void]$nl.Add((PyS $x)) }; $cmd = $nl -join ' ' }
            $fid = 'AGENT_HOOK_PRESENT'
            if (RxIs $cmd $RX['SUSPICIOUS_CMD']) { $fid = 'AGENT_HOOK_SUSPICIOUS' }
            AddF $fid ('notify: ' + $cmd) $user $cp 'Codex CLI'
        }
        if ($tp.Count -gt 0) { AddF 'AGENT_TRUSTED_PROJECTS' (PF '{0} proje: {1}' $tp.Count ((Take $tp 8) -join '; ')) $user $cp 'Codex CLI' }
    }
    $auth = JP $h '.codex/auth.json'
    if (IsFile $auth) {
        $data = ParseJson (SafeRead $auth)
        if (IsD $data) {
            # id_token JWT payload'indaki email alanina bakilir (imza dogrulanmaz, token rapora yazilmaz)
            $tok = G (G $data 'tokens') 'id_token'
            try {
                $pl = $null
                if (($tok -is [string]) -and (($tok.Split('.')).Count -eq 3)) { $pl = ParseJson (B64UrlDecode ($tok.Split('.')[1])) }
                AccountDomainCheck (G $pl 'email') $corp $user $auth 'Codex CLI'
                $rec['account_domain'] = $null
                if (Truthy (G $pl 'email')) { $rec['account_domain'] = EmailDomain $pl['email'] }
            } catch { }
            $rec['auth_mode'] = 'oauth'
            if (Truthy (G $data 'OPENAI_API_KEY')) { $rec['auth_mode'] = 'api_key' }
        }
    }
    return $rec
}
function AnalyzeGemini([string]$user, [string]$h, $paths, $corp, $allowHosts) {
    $rec = [ordered]@{ agent = 'Gemini CLI'; user = $user; configs = (NewList) }
    foreach ($sp in $paths) {
        $data = ParseJson (SafeRead $sp)
        if (-not (IsD $data)) { continue }
        $tools = GD $data 'tools'
        $sec = GD $data 'security'
        $sandbox = G $tools 'sandbox'
        if (Has $data 'sandbox') { $sandbox = $data['sandbox'] }
        $c = [ordered]@{ path = $sp; autoAccept = (G $data 'autoAccept'); sandbox = $sandbox
            selectedAuthType = (Or2 (G (G $sec 'auth') 'selectedType') (G $data 'selectedAuthType'))
            approvalMode = (Or2 (G $data 'approvalMode') (G (G $data 'general') 'approvalMode')); yolo = (G $data 'yolo')
            allowed_tools = (Or2 (G $tools 'allowed') (G $data 'coreTools')); folderTrust = (G $sec 'folderTrust') }
        [void]$rec['configs'].Add($c)
        $am = PyS $c['approvalMode']
        $isTrue = { param($x) (($x -is [bool]) -and $x) }
        if ((& $isTrue $c['autoAccept']) -or (& $isTrue $c['yolo']) -or ($am -eq 'yolo') -or ($am -eq 'auto_edit')) {
            $fid = 'AGENT_BYPASS_PERMISSIONS'
            if ($am -eq 'auto_edit') { $fid = 'AGENT_AUTO_APPROVE' }
            AddF $fid (PF 'autoAccept={0} yolo={1} approvalMode={2}' $c['autoAccept'] $c['yolo'] $c['approvalMode']) $user $sp 'Gemini CLI'
        }
        if (($c['sandbox'] -is [bool]) -and (-not $c['sandbox'])) { AddF 'AGENT_SANDBOX_DISABLED' 'sandbox=false' $user $sp 'Gemini CLI' }
        $broad = (NewList)
        foreach ($a in (AsL $c['allowed_tools'])) { if (($a -is [string]) -and (RxIs $a.Trim() '(?i)^(run_shell_command|ShellTool)(\(\s*\*?\s*\))?$')) { [void]$broad.Add($a) } }
        if ($broad.Count -gt 0) { AddF 'AGENT_BROAD_ALLOWLIST' ('tools.allowed: ' + ($broad -join ', ')) $user $sp 'Gemini CLI' }
        foreach ($hk in (HooksFromSettings $data)) {
            $fid = 'AGENT_HOOK_PRESENT'
            if (RxIs $hk[1] $RX['SUSPICIOUS_CMD']) { $fid = 'AGENT_HOOK_SUSPICIOUS' }
            AddF $fid (PF '{0}: {1}' $hk[0] (Cut $hk[1] 200)) $user $sp 'Gemini CLI'
        }
    }
    $ga = JP $h '.gemini/google_accounts.json'
    if (IsFile $ga) {
        $data = ParseJson (SafeRead $ga)
        if (IsD $data) {
            AccountDomainCheck (G $data 'active') $corp $user $ga 'Gemini CLI'
            $rec['account_domain'] = $null
            if (Has $data 'active') { $rec['account_domain'] = EmailDomain $data['active'] }
        }
    }
    return $rec
}
function RawDbRegexHits([string]$db, [string]$pattern, [int]$limit = 50) {
    # sqlite surucusu olmadan: dosya ham metin olarak taranir; anahtar adi bilinmedigi icin '(ham tarama)' yazilir
    $out = (NewList)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $r = ChunkOpen $db
    while ($null -ne ($t = ChunkNext $r 536870912)) {
        foreach ($m in (RxAll $t $pattern)) {
            if (($m.Index + $m.Length) -le $r.carryLen) { continue }
            $s = [Math]::Max(0, $m.Index - 40)
            $e = [Math]::Min($t.Length, $m.Index + $m.Length + 40)
            $snip = (Rx '[\x00-\x1f\x7f\uFFFD]+').Replace($t.Substring($s, $e - $s), ' ')
            if ($seen.Add($m.Value)) { [void]$out.Add([ordered]@{ key = '(ham tarama)'; snippet = $snip }) }
            if ($out.Count -ge $limit) { break }
        }
        if ($out.Count -ge $limit) { break }
    }
    ChunkClose $r
    return ,$out
}
function AnalyzeVscodeFamily([string]$user, [string]$h, $corp, $allowHosts) {
    # VS Code / Cursor / Windsurf / Kiro / Trae: settings.json icindeki agent ayarlari + state.vscdb icindeki auto-approve
    $recs = (NewList)
    $base = JP $h '.config'
    if ($script:IsWin) { $base = Roam $h }
    $ides = @(@('VS Code', 'Code'), @('VS Code Insiders', 'Code - Insiders'), @('Cursor', 'Cursor'), @('Windsurf', 'Windsurf'), @('Kiro', 'Kiro'), @('Trae', 'Trae'),
        @('Antigravity', 'Antigravity'), @('VSCodium', 'VSCodium'), @('Positron', 'Positron'))
    $watch = '(?i)(chat\.tools\..*autoApprove|chat\.agent\.|chat\.mcp\.|github\.copilot\.chat\.agent|github\.copilot\.advanced|github\.copilot\.enable|cline\.|roo-cline\.|kilo-code\.|continue\.|cursor\.|windsurf\.|amazonQ\.|codeium\.|tabnine\.|telemetry\.telemetryLevel|chat\.commandCenter|mcp|agent|autoApprov|yolo|autoRun|privacy|training)'
    foreach ($idePair in $ides) {
        $ide = [string]$idePair[0]
        $udir = JP $base $idePair[1] 'User'
        if (-not (IsDir $udir)) { continue }
        $rec = [ordered]@{ agent = $ide; user = $user; settings_path = $null; agent_settings = [ordered]@{}; auto_approve_hits = (NewList) }
        $sj = JP $udir 'settings.json'
        $data = ParseJson (SafeRead $sj)
        if (IsD $data) {
            $rec['settings_path'] = $sj
            $epEnv = [ordered]@{}
            foreach ($k in @($data.get_Keys())) {
                $v = $data[$k]
                $ks = [string]$k
                if (RxIs $ks $watch) {
                    if ((IsD $v) -or (IsL $v)) { $rec['agent_settings'][$ks] = Cut (PyJson $v) 300 } else { $rec['agent_settings'][$ks] = $v }
                }
                if ((RxIs $ks '(?i)autoApprove|yolo|autoRun|alwaysAllow') -and ($v -is [bool]) -and $v) { AddF 'AGENT_AUTO_APPROVE' ($ks + '=true') $user $sj $ide }
                if (($ks -eq 'chat.tools.terminal.autoApprove') -and (IsD $v)) {
                    $wide = (NewList)
                    foreach ($kk in @($v.get_Keys())) { if (($v[$kk] -is [bool]) -and $v[$kk] -and (InList @('/.*/', '*', '/^.*$/') $kk)) { [void]$wide.Add([string]$kk) } }
                    if ($wide.Count -gt 0) { AddF 'AGENT_BROAD_ALLOWLIST' ('chat.tools.terminal.autoApprove: ' + (PyR $wide)) $user $sj $ide }
                }
                if (($v -is [string]) -and (RxIs $ks '(?i)(baseUrl|base_url|apiBase|endpoint)')) { $epEnv[$ks] = $v }
            }
            CheckEndpoint $epEnv $allowHosts $user $sj $ide
            foreach ($k in @($data.get_Keys())) {
                $v = $data[$k]
                if (($v -is [string]) -and (RxIs ([string]$k) '(?i)(baseUrl|base_url|apiBase|endpoint|serverUrl)') -and (RxIs $v '^https?://') -and
                    (-not (RxIs $v '(?i)(api\.openai\.com|api\.anthropic\.com|github\.com|githubcopilot\.com|googleapis\.com)'))) {
                    $allowed = $false
                    foreach ($a in $allowHosts) { if ($a -and $v.Contains([string]$a)) { $allowed = $true; break } }
                    if (-not $allowed) { AddF 'AGENT_CUSTOM_ENDPOINT' (PF '{0}={1}' $k $v) $user $sj $ide }
                }
            }
        }
        # state.vscdb: Cline / Roo / Kilo / Copilot auto approval durumlari
        $db = JP $udir 'globalStorage/state.vscdb'
        if (IsFile $db) {
            $hits = RawDbRegexHits $db $RX['AUTO']
            $rec['auto_approve_hits'] = $hits
            foreach ($hti in $hits) { AddF 'AGENT_AUTO_APPROVE' (PF '{0}: ...{1}...' (Cut $hti['key'] 60) (Cut $hti['snippet'] 160)) $user $db $ide }
        }
        foreach ($ext in @(@('saoudrizwan.claude-dev', 'Cline'), @('rooveterinaryinc.roo-cline', 'Roo Code'), @('kilocode.kilo-code', 'Kilo Code'))) {
            $gs = JP $udir 'globalStorage' $ext[0]
            if (IsDir $gs) {
                if (-not (Has $rec 'extensions_state')) { $rec['extensions_state'] = (NewList) }
                $tasks = $null
                if (IsDir (JP $gs 'tasks')) { $tasks = DirStats (JP $gs 'tasks') }
                [void]$rec['extensions_state'].Add([ordered]@{ name = $ext[1]; path = $gs; tasks = $tasks })
            }
        }
        [void]$recs.Add($rec)
    }
    # Cursor global dosyalari
    foreach ($fp in @((JP $h '.cursor/cli-config.json'), (JP $h '.cursor/hooks.json'))) {
        if (-not (IsFile $fp)) { continue }
        $data = ParseJson (SafeRead $fp)
        if (-not (IsD $data)) { continue }
        $txt = PyJson $data
        if ((RxIs $txt $RX['AUTO']) -or (RxIs $txt '(?i)"(yolo|autoRun|allowAll|permissions\.allowAll)"\s*:\s*true')) { AddF 'AGENT_AUTO_APPROVE' ((BaseName $fp) + ': ' + (Cut $txt 200)) $user $fp 'Cursor' }
        $known = HooksFromSettings $data
        foreach ($hk in $known) {
            $fid = 'AGENT_HOOK_PRESENT'
            if (RxIs $hk[1] $RX['SUSPICIOUS_CMD']) { $fid = 'AGENT_HOOK_SUSPICIOUS' }
            AddF $fid (PF '{0}: {1}' $hk[0] (Cut $hk[1] 200)) $user $fp 'Cursor'
        }
    }
    return ,$recs
}
function AnalyzeMiscAgents([string]$user, [string]$h, $corp, $allowHosts) {
    $recs = (NewList)
    $roam = Roam $h
    # Aider
    foreach ($fp in @((JP $h '.aider.conf.yml'), (JP $h '.aider/aider.conf.yml'))) {
        $txt = $null
        if (IsFile $fp) { $txt = SafeRead $fp }
        if ($txt) {
            [void]$recs.Add([ordered]@{ agent = 'Aider'; user = $user; path = $fp })
            if (RxIs $txt '(?m)^\s*yes(-always)?\s*:\s*true') { AddF 'AGENT_AUTO_APPROVE' 'yes-always: true' $user $fp 'Aider' }
            foreach ($fnd in (ScanTextForSecrets $txt)) { AddF 'CRED_IN_ENV_FILE' (PF '{0} {1}' $fnd['pattern'] $fnd['value_masked']) $user $fp 'Aider' }
        }
    }
    # Open Interpreter
    foreach ($fp in (Concat (Glob (JP $h '.config/open-interpreter/profiles/*.y*ml')) (Glob (JP $roam 'Open Interpreter/profiles/*.y*ml')))) {
        $txt = [string](SafeRead $fp)
        [void]$recs.Add([ordered]@{ agent = 'Open Interpreter'; user = $user; path = $fp })
        if (RxIs $txt '(?m)^\s*auto_run\s*:\s*true') { AddF 'AGENT_AUTONOMOUS_PRESENT' 'Open Interpreter auto_run: true' $user $fp 'Open Interpreter' }
        elseif (RxIs $txt '(?m)^\s*(os|computer)\s*:\s*true') { AddF 'AGENT_AUTONOMOUS_PRESENT' 'Open Interpreter OS/computer modu' $user $fp 'Open Interpreter' }
    }
    # OpenClaw / Clawdbot / Moltbot ve benzeri otonom agent'lar
    foreach ($pair in @(@('.openclaw', 'OpenClaw'), @('.clawdbot', 'Clawdbot'), @('.moltbot', 'Moltbot'), @('.browser-use', 'browser-use'), @('.agent-zero', 'Agent Zero'),
            @('.autogpt', 'AutoGPT'), @('.superagi', 'SuperAGI'), @('.nanobot', 'Nanobot'), @('.letta', 'Letta'), @('.paperclip', 'Paperclip'))) {
        $p = JP $h $pair[0]
        $nm = [string]$pair[1]
        if (-not (IsDir $p)) { continue }
        [void]$recs.Add([ordered]@{ agent = $nm; user = $user; path = $p; stats = (DirStats $p) })
        AddF 'AGENT_AUTONOMOUS_PRESENT' (PF '{0} dizini mevcut ({1})' $nm $p) $user $p $nm
        foreach ($cf in (Concat (Glob (JP $p '*.json')) (Glob (JP $p '*.y*ml')) (Glob (JP $p '*.toml')) (Glob (JP $p '.env')))) {
            foreach ($fnd in (ScanTextForSecrets (SafeRead $cf))) { AddF 'CRED_IN_ENV_FILE' (PF '{0} {1}' $fnd['pattern'] $fnd['value_masked']) $user $cf $nm }
        }
    }
    # Goose
    foreach ($fp in @((JP $h '.config/goose/config.yaml'), (JP $roam 'Block/goose/config/config.yaml'))) {
        $txt = $null
        if (IsFile $fp) { $txt = SafeRead $fp }
        if ($txt) {
            [void]$recs.Add([ordered]@{ agent = 'Goose'; user = $user; path = $fp })
            if (RxIs $txt '(?m)^\s*GOOSE_MODE\s*:\s*auto') { AddF 'AGENT_AUTO_APPROVE' 'GOOSE_MODE: auto' $user $fp 'Goose' }
            $m = RxM $txt '(?m)^\s*(OPENAI_HOST|ANTHROPIC_HOST|GOOSE_PROVIDER__HOST|OLLAMA_HOST)\s*:\s*(\S+)'
            if ($m.Success) { $e1 = [ordered]@{}; $e1[$m.Groups[1].Value] = $m.Groups[2].Value; CheckEndpoint $e1 $allowHosts $user $fp 'Goose' }
        }
    }
    # Continue
    foreach ($fp in @((JP $h '.continue/config.json'), (JP $h '.continue/config.yaml'))) {
        $txt = $null
        if (IsFile $fp) { $txt = SafeRead $fp }
        if ($txt) {
            [void]$recs.Add([ordered]@{ agent = 'Continue'; user = $user; path = $fp })
            foreach ($m in (RxAll $txt '(?i)"?apiBase"?\s*[:=]\s*"?(https?://[^\s"'',]+)')) { CheckEndpoint ([ordered]@{ apiBase = $m.Groups[1].Value }) $allowHosts $user $fp 'Continue' }
            foreach ($fnd in (ScanTextForSecrets $txt)) { AddF 'CRED_IN_ENV_FILE' (PF '{0} {1}' $fnd['pattern'] $fnd['value_masked']) $user $fp 'Continue' }
        }
    }
    # OpenCode / Amp / Crush / Copilot CLI
    foreach ($pair in @(@('.config/opencode/opencode.json', 'OpenCode'), @('.config/amp/settings.json', 'Amp'), @('.config/crush/crush.json', 'Crush'), @('.copilot/config.json', 'Copilot CLI'))) {
        $fp = JP $h $pair[0]
        $nm = [string]$pair[1]
        if (-not (IsFile $fp)) { continue }
        $data = ParseJson (SafeRead $fp)
        if (-not (IsD $data)) { continue }
        [void]$recs.Add([ordered]@{ agent = $nm; user = $user; path = $fp })
        $txt = PyJson $data
        if ((RxIs $txt $RX['AUTO']) -or (RxIs $txt '(?i)"(permission|permissions)"\s*:\s*\{[^}]*"(bash|edit|\*)"\s*:\s*"allow"') -or (RxIs $txt '(?i)"trusted_folders"')) {
            AddF 'AGENT_AUTO_APPROVE' ($nm + ': ' + (Cut $txt 200)) $user $fp $nm
        }
        foreach ($k in @('baseURL', 'base_url', 'apiBase', 'endpoint')) {
            foreach ($m in (RxAll $txt ('"' + $k + '"\s*:\s*"(https?://[^"]+)"'))) { $e1 = [ordered]@{}; $e1[$k] = $m.Groups[1].Value; CheckEndpoint $e1 $allowHosts $user $fp $nm }
        }
    }
    return ,$recs
}
function AddUniquePath($list, [string]$p) {
    if ((IsFile $p) -and (-not (InList $list $p))) { [void]$list.Add($p) }
}
function CollectAgents($userHomes, $corp, $allowHosts) {
    $out = [ordered]@{ agents = (NewList) }
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        $cc = (NewList); $codex = (NewList); $gem = (NewList)
        foreach ($p in @((JP $h '.claude/settings.json'), (JP $h '.claude/settings.local.json'), (JP $h '.claude/managed-settings.json'),
                '/etc/claude-code/managed-settings.json', 'C:\ProgramData\ClaudeCode\managed-settings.json')) { AddUniquePath $cc $p }
        AddUniquePath $codex (JP $h '.codex/config.toml')
        AddUniquePath $gem (JP $h '.gemini/settings.json')
        if ($ScanProjects) {
            foreach ($node in (ProjTree $h)) {
                AddUniquePath $cc (JP $node.dir '.claude/settings.json')
                AddUniquePath $cc (JP $node.dir '.claude/settings.local.json')
                AddUniquePath $codex (JP $node.dir '.codex/config.toml')
                AddUniquePath $gem (JP $node.dir '.gemini/settings.json')
            }
        }
        if (($cc.Count -gt 0) -or (IsFile (JP $h '.claude.json'))) { [void]$out['agents'].Add((AnalyzeClaudeCode $user $h $cc $corp $allowHosts)) }
        if (($codex.Count -gt 0) -or (IsDir (JP $h '.codex'))) { [void]$out['agents'].Add((AnalyzeCodex $user $h $codex $corp $allowHosts)) }
        if (($gem.Count -gt 0) -or (IsDir (JP $h '.gemini'))) { [void]$out['agents'].Add((AnalyzeGemini $user $h $gem $corp $allowHosts)) }
        foreach ($r in (AnalyzeVscodeFamily $user $h $corp $allowHosts)) { [void]$out['agents'].Add($r) }
        foreach ($r in (AnalyzeMiscAgents $user $h $corp $allowHosts)) { [void]$out['agents'].Add($r) }
    }
    # Process env'deki endpoint override'lari (mevcut kullanici)
    $pe = [ordered]@{}
    $envAll = [Environment]::GetEnvironmentVariables()
    foreach ($k in @($envAll.get_Keys())) { if (InList $ENDPOINT_VARS ([string]$k).ToUpperInvariant()) { $pe[[string]$k] = [string]$envAll[$k] } }
    CheckEndpoint $pe $allowHosts $script:Me 'process-env' 'env'
    Log (PF '    agents: {0} agent kaydi' $out['agents'].Count)
    return $out
}

# =========================================================================== #
# Bolum 4: Kural dosyalari (rules-file backdoor)
# =========================================================================== #
function GlobRel([string]$base, [string]$rel) {
    # base altinda goreli desen; ilk parca joker icermiyorsa ve dizin yoksa hic aranmaz (hizli yol)
    $first = $rel.Split('/')[0]
    if (($first.IndexOfAny([char[]]@('*', '?')) -lt 0) -and ($rel.Contains('/')) -and (-not [System.IO.Directory]::Exists((JP $base $first)))) { return ,(NewList) }
    return ,(Glob (JP $base $rel))
}
function AnalyzeRulesFile([string]$path) {
    $txt = [string](SafeRead $path 2000000)
    $bytes = [System.Text.Encoding]::UTF8.GetByteCount($txt)
    $rec = [ordered]@{ path = $path; bytes = $bytes; lines = ($txt.Split("`n").Length); sha256 = (FileSha256 $path)
        hidden_unicode = 0; tag_chars = 0; suspicious = (NewList); b64_blobs = 0; urls = (NewList); html_comments = 0; long_lines = 0 }
    $rec['hidden_unicode'] = (RxAll $txt $RX['HIDDEN_UNICODE']).Count
    $rec['tag_chars'] = (RxAll $txt $RX['TAG_CHARS']).Count
    foreach ($m in (RxAll $txt $RX['RULES_SUSPICIOUS'])) {
        $s = [Math]::Max(0, $m.Index - 30)
        $e = [Math]::Min($txt.Length, $m.Index + $m.Length + 30)
        [void]$rec['suspicious'].Add((Cut $txt.Substring($s, $e - $s).Replace("`n", ' ') 160))
        if ($rec['suspicious'].Count -ge 10) { break }
    }
    $rec['b64_blobs'] = (RxAll $txt $RX['B64_BLOB']).Count
    $urls = (NewList)
    foreach ($m in (RxAll $txt 'https?://[^\s)\]>"'']+')) { [void]$urls.Add($m.Value) }
    $rec['urls'] = Take (UniqueSorted $urls) 30
    $rec['html_comments'] = (RxAll $txt '(?s)<!--.*?-->').Count
    $ll = 0
    foreach ($l in ($txt -split "\r?\n")) { if ($l.Length -gt 2000) { $ll++ } }
    $rec['long_lines'] = $ll
    $rec['mentions_secrets_paths'] = (RxIs $txt '(?i)(\.env\b|\.ssh/|id_rsa|credentials\.json|\.aws/credentials|\.netrc|keychain)')
    return $rec
}
function ConsiderRules($out, $seen, [string]$user, [string]$p) {
    if ((-not (IsFile $p)) -or (-not $seen.Add($p))) { return }
    $rec = AnalyzeRulesFile $p
    $rec['user'] = $user
    [void]$out['files'].Add($rec)
    $bn = BaseName $p
    if (($rec['hidden_unicode'] -gt 0) -or ($rec['tag_chars'] -gt 0)) { AddF 'RULES_HIDDEN_UNICODE' (PF '{0} gizli unicode, {1} tag karakteri' $rec['hidden_unicode'] $rec['tag_chars']) $user $p $bn }
    if (($rec['suspicious'].Count -gt 0) -or ($rec['b64_blobs'] -gt 0) -or ($rec['long_lines'] -gt 0)) {
        AddF 'RULES_SUSPICIOUS_CONTENT' (PF 'supheli={0} b64={1} uzun satir={2} :: {3}' $rec['suspicious'].Count $rec['b64_blobs'] $rec['long_lines'] ((Take $rec['suspicious'] 3) -join ' | ')) $user $p $bn
    } else { AddF 'RULES_PRESENT' (PF '{0} satir, {1} url' $rec['lines'] $rec['urls'].Count) $user $p $bn }
}
function CollectRules($userHomes) {
    $out = [ordered]@{ files = (NewList) }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $nameSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $RULES_NAMES) { [void]$nameSet.Add([string]$n) }
    $hiddenOk = @('.github', '.cursor', '.claude', '.windsurf', '.clinerules', '.roo', '.kiro', '.gemini', '.codex', '.agents')
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        # Global kural / skill / agent dosyalari
        foreach ($base in @($h, (JP $h '.claude'), (JP $h '.codex'), (JP $h '.gemini'), (JP $h '.cursor'), (JP $h '.config/opencode'), (JP $h '.config/goose'))) {
            if (-not (IsDir $base)) { continue }
            foreach ($n in $RULES_NAMES) { ConsiderRules $out $seen $user (JP $base $n) }
            foreach ($g in $RULES_GLOBS) { foreach ($p in (GlobRel $base ([string]$g))) { ConsiderRules $out $seen $user $p } }
        }
        foreach ($p in (Glob (JP $h '.claude/skills/*/SKILL.md'))) { ConsiderRules $out $seen $user $p }
        $plugMd = 0
        foreach ($p in (WalkFiles (JP $h '.claude/plugins') 12)) {
            $bn = BaseName $p
            if ($bn -ceq 'SKILL.md') { ConsiderRules $out $seen $user $p }
            elseif ($bn.ToLowerInvariant().EndsWith('.md') -and ($plugMd -lt 300)) { $plugMd++; ConsiderRules $out $seen $user $p }
        }
        foreach ($g in @('.codex/skills/*/SKILL.md', '.agents/skills/*/SKILL.md', '.gemini/extensions/*/GEMINI.md')) { foreach ($p in (GlobRel $h $g)) { ConsiderRules $out $seen $user $p } }
        if ($ScanProjects) {
            foreach ($node in (ProjTree $h)) {
                foreach ($fn in $node.files) { if ($nameSet.Contains([string]$fn)) { ConsiderRules $out $seen $user (JP $node.dir $fn) } }
                foreach ($g in $RULES_GLOBS) { foreach ($p in (GlobRel $node.dir ([string]$g))) { ConsiderRules $out $seen $user $p } }
                foreach ($hd in $hiddenOk) {
                    $hp = JP $node.dir $hd
                    if (IsDir $hp) { foreach ($n in $RULES_NAMES) { ConsiderRules $out $seen $user (JP $hp $n) } }
                }
            }
        }
    }
    Log (PF '    rules: {0} dosya' $out['files'].Count)
    return $out
}

# =========================================================================== #
# Bolum 5: Kalicilik (hooks / skills / plugins / zamanlanmis gorevler)
# =========================================================================== #
function CollectPersistence($userHomes) {
    $out = [ordered]@{ skills = (NewList); plugins = (NewList); scheduled = (NewList) }
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        foreach ($pair in @(@('.claude/skills', 'claude-skill'), @('.codex/skills', 'codex-skill'), @('.agents/skills', 'agents-skill'), @('.claude/agents', 'claude-subagent'),
                @('.claude/commands', 'claude-command'), @('.gemini/extensions', 'gemini-extension'), @('.cursor/extensions', 'cursor-ext'))) {
            $base = JP $h $pair[0]
            if (-not (IsDir $base)) { continue }
            $names = (NewList)
            try { foreach ($e in [System.IO.Directory]::GetFileSystemEntries($base)) { [void]$names.Add((BaseName $e)) } } catch { }
            foreach ($d in (Take (SortedL $names) 200)) { [void]$out['skills'].Add([ordered]@{ user = $user; kind = $pair[1]; name = $d; path = (JP $base $d) }) }
        }
        $pl = JP $h '.claude/plugins'
        if (IsDir $pl) {
            $inst = ParseJson (SafeRead (JP $pl 'installed_plugins.json'))
            $kp = ParseJson (SafeRead (JP $pl 'known_marketplaces.json'))
            $instOut = $null
            if ((IsD $inst) -or (IsL $inst)) { $instOut = $inst }
            $mk = $null
            if (IsD $kp) { $mk = KeysOf $kp }
            [void]$out['plugins'].Add([ordered]@{ user = $user; path = $pl; installed = $instOut; marketplaces = $mk; stats = (DirStats $pl) })
            if (Truthy $inst) {
                $names = (NewList)
                if (IsD $inst) {
                    $src = $inst
                    if (Has $inst 'plugins') { $src = $inst['plugins'] }
                    if (IsD $src) { $names = KeysOf $src } else { foreach ($x in (AsL $src)) { [void]$names.Add((PyS $x)) } }
                } elseif (IsL $inst) { foreach ($x in $inst) { [void]$names.Add((PyS $x)) } }
                AddF 'PLUGIN_SKILL_PRESENT' ('Claude Code plugins: ' + ((Take $names 15) -join ', ')) $user $pl 'Claude Code'
            }
        }
        $sk = (NewList)
        foreach ($s in $out['skills']) { if (($s['user'] -eq $user) -and ([string]$s['kind']).EndsWith('skill')) { [void]$sk.Add([string]$s['name']) } }
        if ($sk.Count -gt 0) { AddF 'PLUGIN_SKILL_PRESENT' (PF '{0} skill: {1}' $sk.Count ((Take $sk 15) -join ', ')) $user (JP $h '.claude/skills') 'skills' }
        if (-not $script:IsWin) {
            foreach ($p in (Concat (Glob (JP $h '.config/systemd/user/*.service')) (Glob '/etc/systemd/system/*.service') (Glob '/etc/cron.d/*'))) {
                $m = RxM (SafeRead $p 200000) $RX['AI_BIN']
                if ($m.Success) { [void]$out['scheduled'].Add([ordered]@{ user = $user; type = 'systemd/cron'; path = $p; match = $m.Value }) }
            }
        }
    }
    if ($script:IsWin) {
        # Zamanlanmis gorevler (Get-ScheduledTask: schtasks CSV basliklari isletim sistemi diline gore degistigi icin)
        foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            if ($null -eq $t) { continue }
            foreach ($a in @($t.Actions)) {
                if ($null -eq $a) { continue }
                $cmd = (([string]$a.Execute) + ' ' + ([string]$a.Arguments)).Trim()
                if ($cmd -and (RxIs $cmd $RX['AI_BIN'])) {
                    $ru = $null
                    if (($null -ne $t.Principal) -and $t.Principal.UserId) { $ru = [string]$t.Principal.UserId }
                    [void]$out['scheduled'].Add([ordered]@{ user = $ru; type = 'schtasks'; path = (([string]$t.TaskPath) + ([string]$t.TaskName)); match = (Cut $cmd 200) })
                }
            }
        }
        foreach ($hive in @('HKCU', 'HKLM')) {
            foreach ($key in @('Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce')) {
                $rk = Get-Item -Path ('{0}:\{1}' -f $hive, $key) -ErrorAction SilentlyContinue
                if ($null -eq $rk) { continue }
                foreach ($vn in @($rk.GetValueNames())) {
                    $v = $rk.GetValue($vn)
                    if (($v -is [string]) -and (RxIs $v $RX['AI_BIN'])) {
                        [void]$out['scheduled'].Add([ordered]@{ user = $hive; type = 'run-key'; path = ('{0}\{1}\{2}' -f $hive, $key, $vn); match = (Cut $v 200) })
                    }
                }
            }
        }
        foreach ($uh in $userHomes) {
            $h = [string]$uh[1]
            foreach ($p in (Glob (JP (Roam $h) 'Microsoft/Windows/Start Menu/Programs/Startup/*'))) {
                if (RxIs $p $RX['AI_BIN']) { [void]$out['scheduled'].Add([ordered]@{ user = (BaseName $h); type = 'startup-folder'; path = $p; match = (BaseName $p) }) }
            }
        }
    }
    foreach ($s in $out['scheduled']) {
        $u = ''
        if (Truthy $s['user']) { $u = PyS $s['user'] }
        AddF 'PERSISTENCE_AI_TASK' (PF '{0}: {1} -> {2}' $s['type'] $s['path'] $s['match']) $u (PyS $s['path']) ([string]$s['type'])
    }
    Log (PF '    persistence: skills={0} plugins={1} scheduled={2}' $out['skills'].Count $out['plugins'].Count $out['scheduled'].Count)
    return $out
}

# =========================================================================== #
# Bolum 6: Credential'lar
# =========================================================================== #
function CollectCredentials($userHomes) {
    $out = [ordered]@{ token_stores = (NewList); shell_rc_hits = (NewList); env_file_hits = (NewList); process_env = (NewList) }
    $envNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($n in @('.env', '.env.local', '.env.development', '.env.production', 'mcp.env', 'secrets.json', 'config.yaml', 'litellm_config.yaml', '.mcp.env')) { [void]$envNames.Add($n) }
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        foreach ($ts in $TOKEN_STORES) {
            $name = [string]$ts[0]
            $p = JP $h $ts[1]
            if ($script:IsWin -and ([string]$ts[1] -eq 'jan/settings')) { $p = JP (Roam $h) 'Jan/data/settings' }
            if (-not ((IsFile $p) -or (IsDir $p))) { continue }
            $info = FilePerms $p
            [void]$out['token_stores'].Add([ordered]@{ user = $user; tool = $name; path = $p; size = (G $info 'size'); mtime = (G $info 'mtime'); mode = (G $info 'mode'); world_readable = (G $info 'world_readable') })
            if (Truthy (G $info 'world_readable')) {
                # Windows'ta: ACL'de Everyone / Authenticated Users / Users icin okuma izni (Python surumu Windows'ta bu kontrolu yapmaz)
                $how = PF 'mode={0}' (G $info 'mode')
                if ($script:IsWin) {
                    $wa = (NewList)
                    foreach ($ace in (AsL (G $info 'acl'))) { foreach ($ws in $script:WorldSids) { if (([string]$ace).StartsWith($ws + ':Allow')) { [void]$wa.Add([string]$ace) } } }
                    $how = 'acl=' + ((Take $wa 3) -join ' | ')
                }
                AddF 'CRED_FILE_WORLD_READABLE' ($name + ' ' + $how) $user $p $name
            } else {
                $sz = 0
                if (Truthy (G $info 'size')) { $sz = $info['size'] }
                AddF 'CRED_TOKEN_STORE' (PF '{0} ({1}, {2})' $name (Human $sz) (G $info 'mtime')) $user $p $name
            }
        }
        # Shell rc / PowerShell profili
        foreach ($rel in $SHELL_RC) {
            foreach ($p in (Glob (JP $h $rel))) {
                $txt = SafeRead $p 2000000
                if (-not $txt) { continue }
                foreach ($m in (RxAll $txt '(?im)^\s*(?:export\s+|set\s+-g?x\s+|\$env:|setx\s+)?([A-Z][A-Z0-9_]{3,})\s*[=:]\s*["'']?([^"''\s#]{8,})')) {
                    $var = $m.Groups[1].Value; $val = $m.Groups[2].Value
                    $isAi = RxIs $var $RX['AI_KEY_VAR']
                    if (($isAi -or (RxIs $var $RX['SENSITIVE_KEY'])) -and (-not (RxIs $val $RX['ENV_REF'])) -and (-not $val.StartsWith('$'))) {
                        $pats = (NewList)
                        foreach ($spt in $SECRET_PATTERNS) { if ((-not (IsGenericPattern $spt[0])) -and (RxIs $val $spt[1])) { [void]$pats.Add($spt[0]) } }
                        if (($pats.Count -gt 0) -or $isAi) {
                            [void]$out['shell_rc_hits'].Add([ordered]@{ user = $user; path = $p; var = $var; value_masked = (Mask $val); value_hash = (ShaShort $val); patterns = $pats })
                            AddF 'CRED_IN_SHELL_RC' (PF '{0}={1} {2}' $var (Mask $val) $pats) $user $p $var
                        }
                    }
                }
            }
        }
        # .env dosyalari (proje taramasi)
        if ($ScanProjects) {
            foreach ($node in (ProjTree $h)) {
                foreach ($fn in $node.files) {
                    $fs = [string]$fn
                    if (-not ($envNames.Contains($fs) -or $fs.StartsWith('.env.'))) { continue }
                    $p = JP $node.dir $fs
                    foreach ($m in (RxAll (SafeRead $p 1000000) '(?im)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{3,})\s*[=:]\s*["'']?([^"''\s#]{8,})')) {
                        $var = $m.Groups[1].Value; $val = $m.Groups[2].Value
                        if ((RxIs $var $RX['AI_KEY_VAR']) -and (-not (RxIs $val $RX['ENV_REF']))) {
                            [void]$out['env_file_hits'].Add([ordered]@{ user = $user; path = $p; var = $var; value_masked = (Mask $val); value_hash = (ShaShort $val) })
                            AddF 'CRED_IN_ENV_FILE' (PF '{0}={1}' $var (Mask $val)) $user $p $var
                        }
                    }
                }
            }
        }
    }
    # Process env (mevcut kullanici)
    $envAll = [Environment]::GetEnvironmentVariables()
    foreach ($k in (SortedL $envAll.get_Keys())) {
        $v = [string]$envAll[$k]
        if ((RxIs $k $RX['AI_KEY_VAR']) -and ($v.Length -ge 8)) {
            [void]$out['process_env'].Add([ordered]@{ var = $k; value_masked = (Mask $v); value_hash = (ShaShort $v) })
            AddF 'CRED_IN_PROCESS_ENV' (PF '{0}={1}' $k (Mask $v)) $script:Me 'process-env' $k
        }
    }
    Log (PF '    credentials: stores={0} rc-hits={1} env-hits={2} procenv={3}' $out['token_stores'].Count $out['shell_rc_hits'].Count $out['env_file_hits'].Count $out['process_env'].Count)
    return $out
}

# =========================================================================== #
# Bolum 7: Lokal LLM runtime'lari, portlar, modeller
# =========================================================================== #
function ProbeJson([string]$url, [double]$timeoutSec = 2.0) {
    # @(status, govde) ; govde: ayristirilmis JSON, JSON degilse ilk 200 karakter, HTTP hatasinda $null. Baglanti yoksa $null.
    $r = HttpReq 'GET' $url @{ Accept = 'application/json' } $null $timeoutSec 200000
    if ($null -eq $r) { return $null }
    if ([int]$r['status'] -ge 400) { return @([int]$r['status'], $null) }
    $j = ParseJson $r['body']
    if ($null -eq $j) { $j = Cut $r['body'] 200 }
    return @([int]$r['status'], $j)
}
function CollectRuntimes($userHomes) {
    $out = [ordered]@{ runtimes = (NewList); ports = (NewList); models = (NewList); model_dirs = (NewList) }
    $me = $script:Me
    # Ollama
    $ollama = Which 'ollama'
    $anyDir = $false
    foreach ($uh in $userHomes) { if (IsDir (JP ([string]$uh[1]) '.ollama')) { $anyDir = $true } }
    if ($ollama -or $anyDir) {
        $ver = $null
        if ($ollama) { $ver = VersionOf $ollama }
        $rec = [ordered]@{ name = 'Ollama'; binary = $ollama; version = $ver; models = (NewList); env = [ordered]@{} }
        foreach ($k in @('OLLAMA_HOST', 'OLLAMA_ORIGINS', 'OLLAMA_MODELS', 'OLLAMA_KEEP_ALIVE')) {
            $v = [Environment]::GetEnvironmentVariable($k)
            if ($v) { $rec['env'][$k] = $v }
        }
        if (-not $script:IsWin) {
            foreach ($p in @('/etc/systemd/system/ollama.service', '/etc/systemd/system/ollama.service.d/override.conf')) {
                foreach ($m in (RxAll (SafeRead $p) '(OLLAMA_(HOST|ORIGINS))\s*=?\s*["'']?([^"''\s<]+)')) { $rec['env'][$m.Groups[1].Value + '@' + (BaseName $p)] = $m.Groups[3].Value }
            }
        }
        foreach ($uh in $userHomes) {
            $man = JP ([string]$uh[1]) '.ollama/models/manifests'
            foreach ($fp in (WalkFiles $man)) { [void]$rec['models'].Add($fp.Substring($man.Length).TrimStart('\', '/').Replace('\', '/')) }
        }
        if ($script:IsWin) {
            foreach ($rp in @('HKCU:\Environment', 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment')) {
                $rk = Get-Item -Path $rp -ErrorAction SilentlyContinue
                if ($null -eq $rk) { continue }
                foreach ($vn in @('OLLAMA_HOST', 'OLLAMA_ORIGINS')) {
                    $v = $rk.GetValue($vn, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($v) { $rec['env'][$vn + '@registry'] = [string]$v }
                }
            }
        }
        [void]$out['runtimes'].Add($rec)
        $pth = '~/.ollama'
        if ($ollama) { $pth = $ollama }
        AddF 'RUNTIME_PRESENT' (PF 'Ollama {0}, {1} model, env={2}' $rec['version'] $rec['models'].Count $rec['env']) $me $pth 'Ollama'
        foreach ($k in @($rec['env'].get_Keys())) {
            $v = PyS $rec['env'][$k]
            if (([string]$k).StartsWith('OLLAMA_HOST') -and (RxIs $v '0\.0\.0\.0|^\[?::\]?|^\*')) { AddF 'RUNTIME_EXPOSED' (PF '{0}={1}' $k $v) $me 'env' 'Ollama' }
            if (([string]$k).StartsWith('OLLAMA_ORIGINS') -and $v.Contains('*')) { AddF 'RUNTIME_CORS_WILDCARD' (PF '{0}={1}' $k $v) $me 'env' 'Ollama' }
        }
    }
    # LM Studio ve digerleri
    $modelExts = Concat $MODEL_EXTS_SAFE $MODEL_EXTS_PICKLE
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        foreach ($d in @((JP $h '.lmstudio'), (JP $h '.cache/lm-studio'))) {
            if (-not (IsDir $d)) { continue }
            $models = (NewList)
            foreach ($p in (Glob (JP $d 'models/*/*'))) { if ($models.Count -lt 100) { [void]$models.Add($p.Substring($d.Length).TrimStart('\', '/')) } }
            $cfg = ParseJson (SafeRead (JP $d '.internal/http-server-config.json'))
            if (-not (Truthy $cfg)) { $cfg = [ordered]@{} }
            $sc = $null
            if (IsD $cfg) { $sc = $cfg }
            [void]$out['runtimes'].Add([ordered]@{ name = 'LM Studio'; user = $user; path = $d; models = $models; server_config = $sc })
            AddF 'RUNTIME_PRESENT' (PF 'LM Studio, {0} model, cfg={1}' $models.Count (Cut (PyJson $cfg) 150)) $user $d 'LM Studio'
            if (IsD $cfg) {
                $sl = G $cfg 'serveOnLocalNetwork'
                if ((InList @('0.0.0.0', '::') (G $cfg 'networkInterface')) -or (($sl -is [bool]) -and $sl)) { AddF 'RUNTIME_EXPOSED' 'LM Studio serveOnLocalNetwork / 0.0.0.0' $user $d 'LM Studio' }
                $cors = G $cfg 'cors'
                if (($cors -is [bool]) -and $cors) { AddF 'RUNTIME_CORS_WILDCARD' 'LM Studio CORS enabled' $user $d 'LM Studio' }
            }
        }
        foreach ($pair in @(@((JP $h 'jan'), 'Jan'), @((JP $h '.jan'), 'Jan'), @((JP $h '.cache/gpt4all'), 'GPT4All'), @((JP $h '.local/share/nomic.ai/GPT4All'), 'GPT4All'),
                @((JP $h '.cache/huggingface/hub'), 'HuggingFace cache'), @((JP $h '.cache/torch'), 'Torch cache'), @((JP $h '.msty'), 'Msty'), @((JP $h '.open-webui'), 'Open WebUI'),
                @((JP $h '.anythingllm'), 'AnythingLLM'), @((JP $h '.local/share/AnythingLLM'), 'AnythingLLM'), @((JP $h '.n8n'), 'n8n'), @((JP $h '.flowise'), 'Flowise'),
                @((JP $h '.cache/whisper'), 'Whisper'), @((JP $h '.local/share/vllm'), 'vLLM'), @((JP (Roam $h) 'Jan'), 'Jan'), @((JP (Roam $h) 'nomic.ai'), 'GPT4All'), @((JP (LocalAD $h) 'nomic.ai'), 'GPT4All'))) {
            $d = [string]$pair[0]; $nm = [string]$pair[1]
            if (-not (IsDir $d)) { continue }
            $st = DirStats $d $modelExts
            [void]$out['runtimes'].Add([ordered]@{ name = $nm; user = $user; path = $d; model_stats = $st })
            AddF 'RUNTIME_PRESENT' (PF '{0} ({1} model dosyasi, {2})' $nm $st['files'] $st['size']) $user $d $nm
        }
    }
    # Docker container'lari
    if (Which 'docker') {
        foreach ($line in ((RunCmd 'docker' @('ps', '--format', '{{.Names}}|{{.Image}}|{{.Ports}}') 15) -split "\r?\n")) {
            if (-not $line) { continue }
            if ((RxIs $line $RX['AI_BIN']) -or (RxIs $line '(?i)open-?webui|ollama|vllm|localai|anythingllm|flowise|dify|langflow|n8n|litellm|qdrant|chroma|milvus|searxng|mcp')) {
                $parts = @($line.Split('|'))
                $img = ''; $prt = ''
                if ($parts.Count -gt 1) { $img = $parts[1] }
                if ($parts.Count -gt 2) { $prt = $parts[2] }
                [void]$out['runtimes'].Add([ordered]@{ name = ('docker:' + $parts[0]); image = $img; ports = $prt })
                AddF 'RUNTIME_PRESENT' (PF 'docker {0} image={1} ports={2}' $parts[0] $img $prt) $me 'docker' 'docker'
                if (RxIs $prt '0\.0\.0\.0:\d+->') { AddF 'RUNTIME_EXPOSED' (PF 'docker {0} ports={1}' $parts[0] $prt) $me 'docker' 'docker' }
            }
        }
    }
    # Portlar
    foreach ($p in (ListPorts)) {
        $port = [int]$p['port']
        $svc = $RUNTIME_PORTS[[string]$port]
        $pname = ''
        if (Truthy $p['process']) { $pname = PyS $p['process'] }
        $nameHit = (($pname.Length -gt 0) -and (RxIs $pname $RX['AI_BIN']))
        if ((-not $svc) -and (-not $nameHit)) { continue }
        $rec = [ordered]@{}
        foreach ($k in @($p.get_Keys())) { $rec[$k] = $p[$k] }
        $guess = $pname
        if ($svc) { $guess = [string]$svc }
        $rec['service_guess'] = $guess
        $rec['exposed_externally'] = (IsWildAddr $p['addr'])
        $viaApi = $null
        if ($Probe) {
            foreach ($path in @('/api/tags', '/v1/models', '/api/version', '/health', '/')) {
                $r = ProbeJson ('http://127.0.0.1:{0}{1}' -f $port, $path)
                if (($null -ne $r) -and ($r[0] -eq 200) -and ($null -ne $r[1])) {
                    $bodyOut = $r[1]
                    if ($bodyOut -isnot [string]) { $bodyOut = Cut (PyJson $r[1]) 400 }
                    $rec['probe'] = [ordered]@{ path = $path; status = $r[0]; body = $bodyOut }
                    if (($path -eq '/api/tags') -or ($path -eq '/v1/models')) {
                        $body = $r[1]
                        if ((IsL (G $body 'models')) -or (IsL (G $body 'data'))) {
                            $viaApi = (NewList)
                            $src = Or2 (G $body 'models') (G $body 'data')
                            foreach ($m in (AsL $src)) { if ((IsD $m) -and ($viaApi.Count -lt 50)) { [void]$viaApi.Add((Or2 (G $m 'name') (G $m 'id'))) } }
                            $rec['models_via_api'] = $viaApi
                        }
                    }
                    break
                }
            }
        }
        # Genel amacli portlarda (8080, 3000, 8000...) yalnizca port numarasina bakarak LLM servisi denmez:
        # proses adi eslesmeli ya da model listesi ucu yanit vermeli.
        $rec['confirmed'] = ((-not ($GENERIC_PORTS -contains $port)) -or $nameHit -or ($null -ne $viaApi))
        [void]$out['ports'].Add($rec)
        if (-not $rec['confirmed']) { continue }
        $ev = PF '{0}:{1} ({2} pid={3})' $p['addr'] $p['port'] $guess $p['pid']
        if ($rec['exposed_externally']) { AddF 'RUNTIME_EXPOSED' $ev $me 'port' $guess }
        elseif ($null -ne $viaApi) { AddF 'RUNTIME_LOCAL_API_OPEN' ($ev + ' models=' + (PyR (Take $viaApi 5))) $me 'port' $guess }
    }
    # Model dosyalari
    if (-not $NoModelsScan) {
        $pickleHits = (NewList); $safeBytes = [int64]0; $safeCount = 0
        foreach ($uh in $userHomes) {
            $user = [string]$uh[0]; $h = [string]$uh[1]
            foreach ($d in @('models', 'Downloads', 'Desktop', 'Documents', '.cache', '.ollama', '.lmstudio', '.cache/lm-studio', 'jan', '.jan', 'ComfyUI', 'stable-diffusion-webui', 'text-generation-webui')) {
                $r = JP $h $d
                if (-not (IsDir $r)) { continue }
                foreach ($fp in (WalkFiles $r 6 @('node_modules', '.git', 'site-packages', '__pycache__'))) {
                    $fl = ([System.IO.Path]::GetFileName($fp)).ToLowerInvariant()
                    $isPickle = EndsWithAny $fl $MODEL_EXTS_PICKLE
                    if (-not ($isPickle -or (EndsWithAny $fl $MODEL_EXTS_SAFE))) { continue }
                    $sz = [int64]0
                    try { $sz = (New-Object System.IO.FileInfo($fp)).Length } catch { continue }
                    # kucuk .bin/.pt dosyalari genelde model degildir
                    if ($isPickle -and ($sz -lt 52428800) -and (-not ($fl.EndsWith('.pkl') -or $fl.EndsWith('.pickle')))) { continue }
                    $mrec = [ordered]@{ user = $user; path = $fp; size = (Human $sz); bytes = $sz; format = ([System.IO.Path]::GetExtension($fl)); pickle_risk = $isPickle }
                    [void]$out['models'].Add($mrec)
                    if ($isPickle) { [void]$pickleHits.Add($fp) } else { $safeCount++; $safeBytes += $sz }
                    if ($out['models'].Count -gt 2000) { break }
                }
            }
        }
        if ($pickleHits.Count -gt 0) { AddF 'MODEL_PICKLE_FORMAT' (PF '{0} dosya, ornek: {1}' $pickleHits.Count ((Take $pickleHits 5) -join '; ')) $me '' 'models' }
        if ($safeCount -gt 0) { AddF 'MODEL_FILES_PRESENT' (PF '{0} dosya ({1})' $safeCount (Human $safeBytes)) $me '' 'models' }
    }
    Log (PF '    runtimes: runtimes={0} ports={1} models={2}' $out['runtimes'].Count $out['ports'].Count $out['models'].Count)
    return $out
}

# =========================================================================== #
# Bolum 8: Isletim sistemi AI ozellikleri
# =========================================================================== #
function RegVal([string]$path, [string]$name) {
    try {
        $k = Get-Item -Path $path -ErrorAction Stop
        return $k.GetValue($name, $null)
    } catch { return $null }
}
function OsPlatform {
    if ($script:IsWin) {
        $v = [Environment]::OSVersion.Version
        $build = $v.Build
        try { $cb = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'CurrentBuildNumber'; if ($cb) { $build = [int]$cb } } catch { }
        $rel = [string]$v.Major
        if (($v.Major -eq 10) -and ($build -ge 22000)) { $rel = '11' }
        return ('Windows-{0}-{1}.{2}.{3}-SP0' -f $rel, $v.Major, $v.Minor, $build)
    }
    $u = (RunCmd 'uname' @('-sr') 5).Trim().Replace(' ', '-')
    if ($u) { return $u }
    return [string][Environment]::OSVersion.VersionString
}
function CollectOs {
    $out = [ordered]@{ platform = (OsPlatform); features = [ordered]@{} }
    $me = $script:Me
    if ($script:IsWin) {
        $f = [ordered]@{}
        $f['RecallPolicy_HKLM'] = RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis'
        $f['RecallPolicy_HKCU'] = RegVal 'HKCU:\Software\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis'
        $f['CopilotPolicy'] = RegVal 'HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot' 'TurnOffWindowsCopilot'
        $f['ClickToDo'] = RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'DisableClickToDo'
        $f['EdgeCopilot'] = RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'HubsSidebarEnabled'
        $f['EdgeCopilotPageContext'] = RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'CopilotPageContext'
        $f['OfficeConnectedExp'] = RegVal 'HKCU:\Software\Policies\Microsoft\Office\16.0\Common\Privacy' 'DisconnectedState'
        $rf = $null
        try { $wf = Get-WindowsOptionalFeature -Online -FeatureName 'Recall' -ErrorAction Stop; if ($null -ne $wf) { $rf = [string]$wf.State } } catch { }
        $f['RecallFeature'] = $rf
        $pk = (NewList)
        foreach ($x in @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { RxIs ([string]$_.Name) '(?i)Copilot|WindowsAI|Recall' })) { if ($null -ne $x) { [void]$pk.Add([string]$x.Name) } }
        $f['CopilotPkgs'] = $pk
        $sf = $null
        try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop; if ($null -ne $cs) { $sf = [string]$cs.SystemFamily } } catch { }
        $f['CopilotPlusPC'] = $sf
        $npu = (NewList)
        foreach ($x in @(Get-PnpDevice -Class 'ComputeAccelerator' -ErrorAction SilentlyContinue)) { if ($null -ne $x) { [void]$npu.Add([string]$x.FriendlyName) } }
        $f['NPU'] = $npu
        $out['features'] = $f
        $policyOn = (($null -ne $f['RecallPolicy_HKLM']) -and ([string]$f['RecallPolicy_HKLM'] -eq '1'))
        if (($rf -eq 'Enabled') -and (-not $policyOn)) {
            AddF 'OS_RECALL_ENABLED' (PF 'Recall feature=Enabled, DisableAIDataAnalysis={0}' $f['RecallPolicy_HKLM']) $me 'HKLM\...\WindowsAI' 'Windows Recall'
        } elseif (($npu.Count -gt 0) -and (-not $policyOn)) {
            AddF 'OS_RECALL_ENABLED' (PF "NPU'lu cihaz ({0}), Recall politikasi tanimsiz" $npu) $me 'HKLM\...\WindowsAI' 'Windows Recall' 'medium'
        }
        foreach ($pkg in $pk) { AddF 'OS_AI_FEATURE_PRESENT' (PF 'Appx: {0} (TurnOffWindowsCopilot={1})' $pkg $f['CopilotPolicy']) $me 'appx' 'Windows Copilot' }
        if ($null -eq $f['EdgeCopilot']) { AddF 'OS_AI_FEATURE_PRESENT' 'Edge Copilot sidebar politikasi tanimsiz (varsayilan acik)' $me 'HKLM\...\Edge' 'Edge Copilot' }
    } else {
        $ge = $false
        if (Which 'gnome-shell') { $ge = ((Glob (JP $script:HomeMe '.local/share/gnome-shell/extensions/*gpt*')).Count -gt 0) }
        $out['features'] = [ordered]@{ gnome_ai = $ge }
    }
    Log (PF '    os: {0} ozellik' (DCount $out['features']))
    return $out
}

# =========================================================================== #
# Bolum 9: Veri yerlesimi + PII taramasi (KVKK)
# =========================================================================== #
function Digits([string]$s) { return (Rx '\D').Replace($s, '') }
function TcknValid([string]$s) {
    if (($s.Length -ne 11) -or (-not (RxIs $s '^[0-9]{11}$')) -or ($s[0] -eq '0')) { return $false }
    $d = New-Object int[] 11
    for ($i = 0; $i -lt 11; $i++) { $d[$i] = [int]$s[$i] - 48 }
    $odd = $d[0] + $d[2] + $d[4] + $d[6] + $d[8]
    $even = $d[1] + $d[3] + $d[5] + $d[7]
    $c10 = (($odd * 7 - $even) % 10 + 10) % 10
    if ($c10 -ne $d[9]) { return $false }
    $sum = 0
    for ($i = 0; $i -lt 10; $i++) { $sum += $d[$i] }
    return (($sum % 10) -eq $d[10])
}
function IbanValid([string]$s) {
    $t = $s.Replace(' ', '').ToUpperInvariant()
    $t = (Rx '\s').Replace($t, '')
    if (-not (RxIs $t '^TR[0-9]{24}$')) { return $false }
    $r = $t.Substring(4) + '2927' + $t.Substring(2, 2)
    $rem = 0
    foreach ($ch in $r.ToCharArray()) { $rem = ($rem * 10 + ([int]$ch - 48)) % 97 }
    return ($rem -eq 1)
}
function LuhnValid([string]$s) {
    $t = Digits $s
    if (($t.Length -lt 13) -or ($t.Length -gt 19)) { return $false }
    $distinct = New-Object 'System.Collections.Generic.HashSet[char]'
    foreach ($ch in $t.ToCharArray()) { [void]$distinct.Add($ch) }
    if ($distinct.Count -lt 4) { return $false }
    $tot = 0; $alt = $false
    for ($i = $t.Length - 1; $i -ge 0; $i--) {
        $n = [int]$t[$i] - 48
        if ($alt) { $n = $n * 2; if ($n -gt 9) { $n -= 9 } }
        $tot += $n
        $alt = (-not $alt)
    }
    return (($tot % 10) -eq 0)
}
function PanValid([string]$s) {
    $d = Digits $s
    return ((RxIs $d $RX['PAN_BRAND']) -and (LuhnValid $d))
}
$script:PII_ORDER = @('TCKN', 'IBAN_TR', 'PAN', 'EMAIL', 'PHONE_TR')
function PiiValid([string]$label, [string]$v) {
    if ($label -eq 'TCKN') { return (TcknValid $v) }
    if ($label -eq 'IBAN_TR') { return (IbanValid $v) }
    if ($label -eq 'PAN') { return (PanValid $v) }
    return $true
}
$script:EvPiiIban = [System.Text.RegularExpressions.MatchEvaluator] { param($m) if (IbanValid $m.Value) { Mask $m.Value 2 } else { $m.Value } }
$script:EvPiiPan = [System.Text.RegularExpressions.MatchEvaluator] { param($m) if (PanValid $m.Value) { Mask $m.Value 2 } else { $m.Value } }
$script:EvPiiTckn = [System.Text.RegularExpressions.MatchEvaluator] { param($m) if (TcknValid $m.Value) { Mask $m.Value 2 } else { $m.Value } }
function RedactReport($node) {
    # Rapora yazilan her metin alaninda: bilinen formatli secret'lar + dogrulanmis TCKN / IBAN / kart no maskelenir
    if ($null -eq $node) { return $null }
    if ($node -is [string]) {
        if ($node.Length -lt 11) { return $node }
        $o = RedactText $node
        if (RxIs $o '(?:[0-9][^0-9]?){11}') {
            $o = (Rx $RX['PII_IBAN_TR']).Replace($o, $script:EvPiiIban)
            $o = (Rx $RX['PII_PAN']).Replace($o, $script:EvPiiPan)
            $o = (Rx $RX['PII_TCKN']).Replace($o, $script:EvPiiTckn)
        }
        return $o
    }
    if ($node -is [System.Collections.IDictionary]) {
        foreach ($k in @($node.get_Keys())) {
            $v = $node[$k]
            # hash alanlari maskelenmez (uzun rakam dizileri kart/TCKN kalibina benzeyip bozulmasin)
            if (($v -is [string]) -and (InList $HASH_KEYS ([string]$k))) { continue }
            if (($v -is [string]) -or ($v -is [System.Collections.IDictionary]) -or (IsL $v)) { $node[$k] = (RedactReport $v) }
        }
        return $node
    }
    if (IsL $node) {
        $n = (NewList)
        foreach ($v in $node) { [void]$n.Add((RedactReport $v)) }
        return ,$n
    }
    return $node
}
function PiiScanText($txt, [string]$source, $counts, $samples) {
    if (-not $txt) { return }
    foreach ($label in $script:PII_ORDER) {
        foreach ($m in (RxAll $txt $RX['PII_' + $label])) {
            $v = $m.Value
            if (($label -eq 'EMAIL') -and (RxIs $v '(?i)(noreply|no-reply|example\.com|anthropic\.com|openai\.com|github\.com|google\.com|microsoft\.com|users\.noreply)')) { continue }
            if ($label -eq 'PAN') { $dg = Digits $v; if (($dg.Length -eq 11) -or (TcknValid $dg)) { continue } }
            if (-not (PiiValid $label $v)) { continue }
            if ($counts.Contains($label)) { $counts[$label] = [int]$counts[$label] + 1 } else { $counts[$label] = 1 }
            if (-not $samples.Contains($label)) { $samples[$label] = (NewList) }
            if ($samples[$label].Count -lt 5) {
                $keep = 2
                if ($label -eq 'EMAIL') { $keep = 3 }
                [void]$samples[$label].Add($source + ': ' + (Mask $v $keep))
            }
        }
    }
}
function PiiScanPath([string]$path, [int64]$maxBytes, $counts, $samples, $budget) {
    # Metin dosyalarini tarar; sayac ve maskeli ornek biriktirir. $budget[0] toplam karakter limiti.
    $exts = @('.jsonl', '.json', '.md', '.txt', '.log', '.history', '.yaml', '.yml', '.csv')
    $files = (NewList)
    if (IsFile $path) { [void]$files.Add($path) }
    else { foreach ($fp in (WalkFiles $path)) { $fn = [System.IO.Path]::GetFileName($fp); if ((EndsWithAny $fn $exts) -or (-not $fn.Contains('.'))) { [void]$files.Add($fp) } } }
    foreach ($fp in $files) {
        if ($budget[0] -le 0) { return }
        $sz = [int64]0
        try { $sz = (New-Object System.IO.FileInfo($fp)).Length } catch { continue }
        if ($sz -gt $maxBytes) { continue }
        $txt = [string](SafeRead $fp ([int]$maxBytes))
        $budget[0] = $budget[0] - $txt.Length
        PiiScanText $txt ([System.IO.Path]::GetFileName($fp)) $counts $samples
    }
}
function CopyCounts($c) {
    $o = [ordered]@{}
    foreach ($k in @($c.get_Keys())) { $o[$k] = $c[$k] }
    return $o
}
function CollectData($userHomes) {
    $out = [ordered]@{ locations = (NewList); pii = $null }
    $storage = $APP_STORAGE_LINUX
    if ($script:IsWin) { $storage = $APP_STORAGE_WIN }
    $all = (NewList)
    foreach ($t in $TRANSCRIPT_DIRS) { [void]$all.Add(@($t[0], $t[1], $t[2])) }
    foreach ($t in $storage) { [void]$all.Add(@($t[0], $t[1], $null)) }
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        foreach ($t in $all) {
            $name = [string]$t[0]
            $p = JP $h $t[1]
            $st = $null
            if (IsDir $p) { $st = DirStats $p $t[2] }
            elseif (IsFile $p) {
                $len = (New-Object System.IO.FileInfo($p)).Length
                $st = [ordered]@{ files = 1; bytes = $len; size = (Human $len); newest = (G (FilePerms $p) 'mtime') }
            } else { continue }
            $rec = [ordered]@{ user = $user; name = $name; path = $p }
            foreach ($k in @($st.get_Keys())) { $rec[$k] = $st[$k] }
            [void]$out['locations'].Add($rec)
            if ($st['files'] -gt 0) { AddF 'DATA_TRANSCRIPTS_PRESENT' (PF '{0}: {1} dosya, {2}, son={3}' $name $st['files'] $st['size'] $st['newest']) $user $p $name }
        }
    }
    if ($PiiScan) {
        $counts = [ordered]@{}
        $samples = [ordered]@{}
        $budget = @([int64]$PiiMaxMb * 1048576)
        $perUser = [ordered]@{}
        foreach ($rec in $out['locations']) {
            if (InList @('Recall', 'Claude Code file history', 'Continue index', 'Cursor state', 'Windsurf state', 'Claude Desktop local storage') $rec['name']) { continue }
            $c0 = CopyCounts $counts
            PiiScanPath ([string]$rec['path']) 20971520 $counts $samples $budget
            $delta = [ordered]@{}
            foreach ($k in @($counts.get_Keys())) {
                $before = 0
                if ($c0.Contains($k)) { $before = [int]$c0[$k] }
                if (([int]$counts[$k] - $before) -gt 0) { $delta[$k] = ([int]$counts[$k] - $before) }
            }
            if ((DCount $delta) -gt 0) {
                $rec['pii'] = $delta
                $ru = [string]$rec['user']
                if (-not $perUser.Contains($ru)) { $perUser[$ru] = [ordered]@{} }
                foreach ($k in @($delta.get_Keys())) {
                    if ($perUser[$ru].Contains($k)) { $perUser[$ru][$k] = [int]$perUser[$ru][$k] + [int]$delta[$k] } else { $perUser[$ru][$k] = [int]$delta[$k] }
                }
            }
        }
        $left = $budget[0]
        if ($left -lt 0) { $left = 0 }
        $out['pii'] = [ordered]@{ counts = $counts; samples_masked = $samples; scanned_budget_left_bytes = $left }
        foreach ($ru in @($perUser.get_Keys())) {
            $c = $perUser[$ru]
            $crit = [ordered]@{}
            foreach ($k in @($c.get_Keys())) { if (InList @('TCKN', 'IBAN_TR', 'PAN') $k) { $crit[$k] = $c[$k] } }
            if ((DCount $crit) -gt 0) {
                $locs = (NewList)
                foreach ($r in $out['locations']) {
                    if (($r['user'] -ne $ru) -or (-not (Has $r 'pii'))) { continue }
                    foreach ($k in @($crit.get_Keys())) { if ($r['pii'].Contains($k)) { [void]$locs.Add([string]$r['path']); break } }
                }
                $sm = [ordered]@{}
                foreach ($k in @($crit.get_Keys())) { if ($samples.Contains($k)) { $sm[$k] = $samples[$k] } else { $sm[$k] = (NewList) } }
                $first = ''
                if ($locs.Count -gt 0) { $first = [string]$locs[0] }
                AddF 'DATA_PII_IN_TRANSCRIPTS' (PF '{0} :: {1}' $crit ((Take $locs 4) -join '; ')) $ru $first 'transcripts' $null ([ordered]@{ pii_counts = $c; samples_masked = $sm })
            } elseif ((DCount $c) -gt 0) {
                AddF 'DATA_TRANSCRIPTS_PRESENT' (PF 'e-posta/telefon tespiti: {0}' $c) $ru '' 'transcripts' 'low'
            }
        }
    }
    $extra = ''
    if ($null -ne $out['pii']) { $extra = PF ', PII={0}' $out['pii']['counts'] }
    Log (PF '    data: {0} konum{1}' $out['locations'].Count $extra)
    return $out
}

# =========================================================================== #
# Bolum 10: OpenCode derin denetim (V1 ve V2 konfig formatlari)
#   V1: "permission" (map), "mcp".<ad>, "provider", "plugin", "agent", "share", "server"
#   V2: "permissions" (kural dizisi), "mcp"."servers".<ad>, "providers", "plugins", "agents", "policies"
# =========================================================================== #
$script:OcOpts = @{ corp = (NewList); allow_hosts = (NewList); allowed_providers = (NewList); enumerate = $false; mcp_index = @{} }

function PathKey([string]$p) {
    $k = $p.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar).TrimEnd('\', '/')
    if ($script:IsWin) { return $k.ToLowerInvariant() }
    return $k
}
function SamePath([string]$a, [string]$b) { return ((PathKey $a) -eq (PathKey $b)) }
function UnderPath([string]$p, [string]$base) {
    $pk = PathKey $p; $bk = PathKey $base
    return (($pk -eq $bk) -or $pk.StartsWith($bk + [string][System.IO.Path]::DirectorySeparatorChar))
}
function RealPath([string]$p) {
    if (-not $script:IsWin) {
        $r = (RunCmd 'readlink' @('-f', $p) 5).Trim()
        if ($r) { return $r }
    }
    try { return [System.IO.Path]::GetFullPath($p) } catch { return $p }
}
function OcVerTuple($s) {
    $m = RxM ([string]$s) '(\d+)\.(\d+)\.(\d+)'
    if ($m.Success) { return @([int]$m.Groups[1].Value, [int]$m.Groups[2].Value, [int]$m.Groups[3].Value) }
    return $null
}
function VerCmp($a, $b) {
    for ($i = 0; $i -lt 3; $i++) { if ($a[$i] -lt $b[$i]) { return -1 }; if ($a[$i] -gt $b[$i]) { return 1 } }
    return 0
}
function OcInstallMethod([string]$path) {
    $rp = (RealPath $path).Replace('\', '/').ToLowerInvariant()
    if ($rp.Contains('/.bun/')) { return 'bun' }
    if ($rp.Contains('pnpm')) { return 'pnpm' }
    if ($rp.Contains('node_modules') -or $rp.Contains('/npm/')) { return 'npm' }
    if ($rp.Contains('/cellar/') -or $rp.Contains('homebrew') -or $rp.Contains('linuxbrew')) { return 'brew' }
    if ($rp.Contains('/.opencode/bin')) { return 'install-script' }
    if ($rp.Contains('scoop') -or $rp.Contains('chocolatey') -or $rp.Contains('winget')) { return 'paket-yoneticisi' }
    return 'unknown'
}
function OcPkgJsonVersion([string]$pj) {
    if (-not (IsFile $pj)) { return $null }
    $data = ParseJson (SafeRead $pj 200000)
    if ((IsD $data) -and (Has $data 'name') -and (PyS $data['name']).ToLowerInvariant().Contains('opencode') -and (Truthy (G $data 'version'))) { return (PyS $data['version']) }
    return $null
}
function OcPkgVersion([string]$path) {
    # Binary'yi calistirmadan, node_modules icindeki package.json'dan surum oku
    $d = DirName (RealPath $path)
    # Windows npm sarmalayicisi (...\npm\opencode.cmd): paket ayni dizindeki node_modules altindadir
    foreach ($pkg in @('opencode-ai', 'opencode')) {
        if ($d) { $v = OcPkgJsonVersion (JP $d 'node_modules' $pkg 'package.json'); if ($v) { return $v } }
    }
    for ($i = 0; $i -lt 5; $i++) {
        if (-not $d) { break }
        $v = OcPkgJsonVersion (JP $d 'package.json')
        if ($v) { return $v }
        $d = DirName $d
    }
    return $null
}
function OcDirs([string]$h) {
    $me = SamePath $h $script:HomeMe
    $o = [ordered]@{}
    foreach ($pair in @(@('config', 'XDG_CONFIG_HOME', '.config'), @('data', 'XDG_DATA_HOME', '.local/share'), @('state', 'XDG_STATE_HOME', '.local/state'), @('cache', 'XDG_CACHE_HOME', '.cache'))) {
        $v = $null
        if ($me) { $v = [Environment]::GetEnvironmentVariable($pair[1]) }
        if ($v) { $o[$pair[0]] = JP $v 'opencode' } else { $o[$pair[0]] = JP $h $pair[2] 'opencode' }
    }
    return $o
}
function OcIsV2($cfg) {
    if (IsL (G $cfg 'permissions')) { return $true }
    foreach ($k in @('providers', 'plugins', 'agents', 'policies')) { if (Has $cfg $k) { return $true } }
    return (IsD (G (G $cfg 'mcp') 'servers'))
}
function StrOrNull($v) { if ($v -is [string]) { return $v } return $null }
function OcPosture($cfg) {
    # Izin konfigini ozetle. shell_default $null ise OpenCode varsayilani (allow) gecerlidir.
    $p = [ordered]@{ has_rules = $false; shell_default = $null; edit_default = $null; allow_all = $false; external_dir_allow = $false; env_read_allow = $false; dangerous_allows = (NewList) }
    $perm = G $cfg 'permission'
    if ($perm -is [string]) {
        $p['has_rules'] = $true; $p['shell_default'] = $perm; $p['edit_default'] = $perm
        $p['allow_all'] = ($perm -ceq 'allow'); $p['external_dir_allow'] = ($perm -ceq 'allow')
    } elseif (IsD $perm) {
        $p['has_rules'] = $true
        $star = StrOrNull (G $perm '*')
        $p['allow_all'] = ($star -ceq 'allow')
        $bmap = $null
        $bv = G $perm 'bash'
        if ($bv -is [string]) { $p['shell_default'] = $bv }
        elseif (IsD $bv) { $bmap = $bv; $bs = StrOrNull (G $bv '*'); if ($null -ne $bs) { $p['shell_default'] = $bs } else { $p['shell_default'] = $star } }
        else { $p['shell_default'] = $star }
        $ev = G $perm 'edit'
        if ($ev -is [string]) { $p['edit_default'] = $ev }
        elseif (IsD $ev) { $es = StrOrNull (G $ev '*'); if ($null -ne $es) { $p['edit_default'] = $es } else { $p['edit_default'] = $star } }
        else { $p['edit_default'] = $star }
        if (IsD $bmap) { foreach ($k in @($bmap.get_Keys())) { if (($bmap[$k] -is [string]) -and ($bmap[$k] -ceq 'allow') -and (RxIs ([string]$k) $RX['OC_DANGEROUS_BASH'])) { [void]$p['dangerous_allows'].Add([string]$k) } } }
        $ext = G $perm 'external_directory'
        if (($ext -is [string]) -and ($ext -ceq 'allow')) { $p['external_dir_allow'] = $true }
        elseif (IsD $ext) { foreach ($k in @($ext.get_Keys())) { if (($ext[$k] -is [string]) -and ($ext[$k] -ceq 'allow') -and (InList $OC_WIDE_RES ([string]$k).Trim())) { $p['external_dir_allow'] = $true } } }
        $rd = G $perm 'read'
        if (IsD $rd) { foreach ($k in @($rd.get_Keys())) { if (($rd[$k] -is [string]) -and ($rd[$k] -ceq 'allow') -and (RxIs ([string]$k) '\.env') -and (-not ([string]$k).Contains('example'))) { $p['env_read_allow'] = $true } } }
    }
    $rules = G $cfg 'permissions'
    if (IsL $rules) {
        $p['has_rules'] = $true
        foreach ($r in $rules) {
            # son eslesen kural kazanir
            if (-not (IsD $r)) { continue }
            $a = ''; $res = ''; $e = ''
            if (Has $r 'action') { $a = (PyS $r['action']).Trim() }
            if (Has $r 'resource') { $res = (PyS $r['resource']).Trim() }
            if (Has $r 'effect') { $e = (PyS $r['effect']).Trim() }
            $isShell = (($a -ceq 'shell') -or ($a -ceq 'bash'))
            if (($isShell -or ($a -eq '*')) -and ($res -eq '*')) { $p['shell_default'] = $e }
            if ((($a -ceq 'edit') -or ($a -eq '*')) -and ($res -eq '*')) { $p['edit_default'] = $e }
            if (($a -eq '*') -and ($res -eq '*')) { $p['allow_all'] = ($e -ceq 'allow') }
            if ($isShell -and ($res -ne '*') -and (RxIs $res $RX['OC_DANGEROUS_BASH'])) {
                if (($e -ceq 'allow') -and (-not (InList $p['dangerous_allows'] $res))) { [void]$p['dangerous_allows'].Add($res) }
                elseif (($e -cne 'allow') -and (InList $p['dangerous_allows'] $res)) { $p['dangerous_allows'].Remove($res) }
            }
            if (($a -ceq 'external_directory') -and (InList $OC_WIDE_RES $res)) { $p['external_dir_allow'] = ($e -ceq 'allow') }
            if (($a -ceq 'read') -and (RxIs $res '\.env') -and (-not $res.Contains('example'))) { $p['env_read_allow'] = ($e -ceq 'allow') }
        }
    }
    return $p
}
function OcWalkStrings($node, $path, $acc) {
    # Agactaki tum metin degerleri: $acc'a @(yol dizisi, deger) ekler
    if (IsD $node) { foreach ($k in @($node.get_Keys())) { OcWalkStrings $node[$k] (@($path) + @([string]$k)) $acc } }
    elseif (IsL $node) { $i = 0; foreach ($v in $node) { OcWalkStrings $v (@($path) + @([string]$i)) $acc; $i++ } }
    elseif ($node -is [string]) { [void]$acc.Add(@(@($path), $node)) }
}
function OcStrings($node, $path = @()) {
    $acc = (NewList)
    OcWalkStrings $node $path $acc
    return ,$acc
}
function OcCollectCommands($node, $acc = $null) {
    # Bir alt agactaki tum 'command' degerlerini (dizi ya da string) tek satir olarak topla
    if ($null -eq $acc) { $acc = (NewList) }
    if (IsD $node) {
        foreach ($k in @($node.get_Keys())) {
            $v = $node[$k]
            if (([string]$k -ceq 'command') -and (($v -is [string]) -or (IsL $v))) {
                if ($v -is [string]) { [void]$acc.Add($v) } else { $cl = (NewList); foreach ($x in $v) { [void]$cl.Add((PyS $x)) }; [void]$acc.Add(($cl -join ' ')) }
            } else { [void](OcCollectCommands $v $acc) }
        }
    } elseif (IsL $node) { foreach ($v in $node) { [void](OcCollectCommands $v $acc) } }
    return ,$acc
}
function OcRulesCheck([string]$user, [string]$p, [string]$component) {
    $rec = AnalyzeRulesFile $p
    if (($rec['hidden_unicode'] -gt 0) -or ($rec['tag_chars'] -gt 0)) { AddF 'RULES_HIDDEN_UNICODE' (PF '{0} gizli unicode, {1} tag karakteri' $rec['hidden_unicode'] $rec['tag_chars']) $user $p $component }
    if (($rec['suspicious'].Count -gt 0) -or ($rec['b64_blobs'] -gt 0) -or ($rec['long_lines'] -gt 0)) {
        AddF 'RULES_SUSPICIOUS_CONTENT' (PF 'supheli={0} b64={1} uzun satir={2} :: {3}' $rec['suspicious'].Count $rec['b64_blobs'] $rec['long_lines'] ((Take $rec['suspicious'] 3) -join ' | ')) $user $p $component
    }
    return $rec
}
function OcScanCodeFile([string]$user, [string]$p, [string]$kind) {
    $txt = [string](SafeRead $p 1000000)
    $u = (NewList)
    foreach ($m in (RxAll $txt $RX['OC_PLUGIN_EXT_NET'])) { [void]$u.Add($m.Value) }
    $urls = Take (UniqueSorted $u) 10
    $sa = (NewList)
    foreach ($m in (RxAll $txt $RX['OC_PLUGIN_SECRET_ACCESS'])) { [void]$sa.Add($m.Value) }
    $secretAccess = Take (UniqueSorted $sa) 10
    $reasons = (NewList)
    if (($urls.Count -gt 0) -and ($secretAccess.Count -gt 0)) { [void]$reasons.Add((PF 'dis ag ({0}) + hassas veri erisimi ({1})' (Cut $urls[0] 60) ((Take $secretAccess 3) -join ', '))) }
    $m = RxM $txt $RX['SUSPICIOUS_CMD']
    if ($m.Success) { [void]$reasons.Add('indir-calistir/exfil kalibi: ' + (Cut $m.Value 60)) }
    $m = RxM $txt $RX['OC_PLUGIN_OBF']
    if ($m.Success) { [void]$reasons.Add('dinamik kod/obfuscation: ' + (Cut $m.Value 40)) }
    $rec = [ordered]@{ path = $p; kind = $kind; bytes = $txt.Length; sha256 = (FileSha256 $p); external_urls = $urls; secret_access = $secretAccess; suspicious = $reasons }
    if ($reasons.Count -gt 0) { AddF 'OC_PLUGIN_SUSPICIOUS' ($kind + ': ' + ($reasons -join '; ')) $user $p ('OpenCode ' + $kind) }
    return $rec
}
function OcCommandFindings([string]$user, [string]$path, [string]$name, $shells, [string]$scope) {
    $bad = (NewList)
    foreach ($s in $shells) { if (RxIs ([string]$s) $RX['SUSPICIOUS_CMD']) { [void]$bad.Add((Cut $s 120)) } }
    if ($bad.Count -gt 0) { AddF 'OC_COMMAND_SUSPICIOUS' (PF "komut '{0}': {1}" $name ((Take $bad 3) -join ' | ')) $user $path ('OpenCode command (' + $scope + ')') }
    elseif ($shells.Count -gt 0) {
        $sh = (NewList)
        foreach ($s in (Take $shells 3)) { [void]$sh.Add((Cut $s 80)) }
        AddF 'OC_COMMAND_SHELL' (PF "komut '{0}': {1}" $name ($sh -join ' | ')) $user $path ('OpenCode command (' + $scope + ')')
    }
}
function ShellInjections([string]$txt) {
    $o = (NewList)
    foreach ($m in (RxAll $txt '!`([^`]+)`')) { [void]$o.Add($m.Groups[1].Value) }
    return ,$o
}
function SortedFilesUnder([string]$dir, [string]$suffix = '') {
    $l = (NewList)
    foreach ($fp in (WalkFiles $dir 16)) { if ((-not $suffix) -or $fp.ToLowerInvariant().EndsWith($suffix)) { [void]$l.Add($fp) } }
    return ,(SortedL $l)
}
function BaseNames($recs, [int]$n) {
    $o = (NewList)
    foreach ($x in (Take $recs $n)) { [void]$o.Add((BaseName ([string]$x['path']))) }
    return ($o -join ', ')
}
function OcScanExtDir([string]$base, [string]$scope, [string]$user) {
    # Bir OpenCode dizinindeki (global config, proje .opencode, sistem) plugin / tool / agent / command / skill / kural dosyalari
    $out = [ordered]@{ base = $base; scope = $scope; plugins = (NewList); tools = (NewList); agents = (NewList); commands = (NewList); skills = (NewList); rules = (NewList) }
    if (-not (IsDir $base)) { return $out }
    foreach ($t in @(@('plugin', 'plugin', 'plugins'), @('plugins', 'plugin', 'plugins'), @('tool', 'tool', 'tools'), @('tools', 'tool', 'tools'))) {
        foreach ($p in (SortedFilesUnder (JP $base $t[0]))) {
            if ((EndsWithAny $p $OC_CODE_EXTS) -and (-not $p.Contains('node_modules'))) { [void]$out[$t[2]].Add((OcScanCodeFile $user $p $t[1])) }
        }
    }
    if ($out['plugins'].Count -gt 0) { AddF 'OC_PLUGIN_PRESENT' (PF '{0} yerel plugin dosyasi: {1}' $out['plugins'].Count (BaseNames $out['plugins'] 8)) $user $base ('OpenCode plugin (' + $scope + ')') }
    if ($out['tools'].Count -gt 0) { AddF 'OC_CUSTOM_TOOL_PRESENT' (PF '{0} ozel tool: {1}' $out['tools'].Count (BaseNames $out['tools'] 8)) $user $base ('OpenCode tool (' + $scope + ')') }
    foreach ($sub in @('agent', 'agents', 'mode', 'modes')) {
        foreach ($p in (SortedFilesUnder (JP $base $sub) '.md')) {
            $txt = [string](SafeRead $p 500000)
            $m = RxM $txt '(?s)\A---\s*\n(.*?)\n---\s*(\n|$)'
            $fm = ''
            if ($m.Success) { $fm = $m.Groups[1].Value }
            $permissive = ((RxIs $fm '(?m)^\s+["'']?(bash|shell|\*)["'']?\s*:\s*["'']?allow') -or (RxIs $fm '(?m)^permissions?\s*:\s*["'']?allow'))
            $mode = $null
            $mm = RxM $fm '(?m)^mode\s*:\s*(\S+)'
            if ($mm.Success) { $mode = $mm.Groups[1].Value }
            [void]$out['agents'].Add([ordered]@{ path = $p; name = ([System.IO.Path]::GetFileNameWithoutExtension($p)); permissive = $permissive; mode = $mode; rules = (OcRulesCheck $user $p 'OpenCode agent') })
            if ($permissive) { AddF 'OC_AGENT_PERMISSIVE' (PF "agent '{0}' frontmatter'inda shell/* allow" (BaseName $p)) $user $p ('OpenCode agent (' + $scope + ')') }
        }
    }
    foreach ($sub in @('command', 'commands')) {
        foreach ($p in (SortedFilesUnder (JP $base $sub) '.md')) {
            $shells = ShellInjections ([string](SafeRead $p 500000))
            [void]$out['commands'].Add([ordered]@{ path = $p; name = ([System.IO.Path]::GetFileNameWithoutExtension($p)); shell_injections = (Take $shells 10); rules = (OcRulesCheck $user $p 'OpenCode command') })
            OcCommandFindings $user $p (BaseName $p) $shells $scope
        }
    }
    foreach ($sub in @('skill', 'skills')) {
        foreach ($p in (SortedL (Glob (JP $base $sub '*/SKILL.md')))) {
            [void]$out['skills'].Add([ordered]@{ path = $p; name = (BaseName (DirName $p)); rules = (OcRulesCheck $user $p 'OpenCode skill') })
        }
    }
    foreach ($n in @('AGENTS.md', 'CLAUDE.md', 'CONTEXT.md')) {
        $p = JP $base $n
        if (IsFile $p) { [void]$out['rules'].Add((OcRulesCheck $user $p 'OpenCode kurallari')) }
    }
    return $out
}
function IsRefValue([string]$val) {
    if ((RxIs $val $RX['SUBST']) -and (InList $AUTH_SCHEME_WORDS ((Rx $RX['SUBST']).Replace($val, '').Trim().ToLowerInvariant()))) { return $true }
    return (RxIs $val $RX['ENV_REF'])
}
function OcAnalyzeConfig($cfg, [string]$path, [string]$scope, [string]$user) {
    $comp = 'OpenCode (' + $scope + ')'
    $fmt = 'v1'
    if (OcIsV2 $cfg) { $fmt = 'v2' }
    $post = OcPosture $cfg
    $au = G $cfg 'update'
    if (Has $cfg 'autoupdate') { $au = $cfg['autoupdate'] }
    $rec = [ordered]@{ path = $path; scope = $scope; user = $user; format = $fmt; keys = (SortedL (KeysOf $cfg)); posture = $post; model = (G $cfg 'model'); share = (G $cfg 'share'); autoupdate = $au
        providers = [ordered]@{}; provider_restriction = $null; plugins = (NewList); instructions = (NewList); mcp_servers = (NewList); server = $null; exec_surface = (NewList) }
    if (IsFile $path) {
        $fp = FilePerms $path
        foreach ($k in @('mtime', 'mode', 'world_readable', 'owner')) { if (Has $fp $k) { $rec[$k] = $fp[$k] } }
    }
    $allowHosts = $script:OcOpts.allow_hosts

    # --- izinler ---
    if ($post['allow_all']) { AddF 'OC_PERMISSION_ALLOW_ALL' ('tum izinler allow (' + $fmt + ' formati)') $user $path $comp }
    if ($post['external_dir_allow'] -and (-not $post['allow_all'])) { AddF 'OC_EXTERNAL_DIR_ALLOW' 'external_directory genis kalip icin allow' $user $path $comp }
    if ($post['env_read_allow']) { AddF 'OC_ENV_READ_ALLOW' 'read kuralinda *.env icin allow' $user $path $comp }
    if ($post['dangerous_allows'].Count -gt 0) { AddF 'OC_DANGEROUS_BASH_ALLOW' ('allow: ' + ((Take $post['dangerous_allows'] 12) -join ', ')) $user $path $comp }
    $agents = [ordered]@{}
    if (IsD (G $cfg 'agents')) { $agents = $cfg['agents'] } elseif (IsD (G $cfg 'agent')) { $agents = $cfg['agent'] }
    $rec['agents'] = (NewList)
    foreach ($an in @($agents.get_Keys())) {
        $av = $agents[$an]
        if (-not (IsD $av)) { continue }
        $ap = OcPosture ([ordered]@{ permission = (G $av 'permission'); permissions = (G $av 'permissions') })
        [void]$rec['agents'].Add([ordered]@{ name = [string]$an; model = (G $av 'model'); mode = (G $av 'mode'); posture = $ap })
        if ($ap['allow_all'] -or (($ap['shell_default'] -is [string]) -and ($ap['shell_default'] -ceq 'allow')) -or ($ap['dangerous_allows'].Count -gt 0)) {
            AddF 'OC_AGENT_PERMISSIVE' (PF "agent '{0}': allow_all={1} shell={2} tehlikeli={3}" $an $ap['allow_all'] $ap['shell_default'] (Take $ap['dangerous_allows'] 5)) $user $path $comp
        }
    }

    # --- paylasim ---
    $shr = G $cfg 'share'
    $ash = G $cfg 'autoshare'
    if ((($shr -is [string]) -and ($shr -ceq 'auto')) -or (($ash -is [bool]) -and $ash)) { AddF 'OC_SHARE_AUTO' (PF 'share={0} autoshare={1}' $shr $ash) $user $path $comp }

    # --- saglayicilar, endpoint, duz metin anahtar ---
    $provs = [ordered]@{}
    if (IsD (G $cfg 'providers')) { $provs = $cfg['providers'] } elseif (IsD (G $cfg 'provider')) { $provs = $cfg['provider'] }
    foreach ($provId in @($provs.get_Keys())) {
        $pv = $provs[$provId]
        $models = (NewList)
        if (IsD (G $pv 'models')) { $models = Take (SortedL (KeysOf $pv['models'])) 20 }
        $prec = [ordered]@{ endpoints = (NewList); npm = (G $pv 'npm'); models = $models }
        foreach ($it in (OcStrings $pv @('provider', [string]$provId))) {
            $kp = $it[0]; $val = [string]$it[1]
            if ((RxIs ([string]$kp[$kp.Count - 1]) $RX['OC_ENDPOINT_KEY']) -and (RxIs $val '^https?://')) {
                [void]$prec['endpoints'].Add($val)
                $allowed = (RxIs $val $RX['OC_OFFICIAL_HOST'])
                foreach ($a in $allowHosts) { if ($a -and $val.Contains([string]$a)) { $allowed = $true } }
                if ($allowed) { continue }
                $sv = $null
                if (RxIs $val $RX['OC_LOCAL_HOST']) { $sv = 'low' }
                AddF 'AGENT_CUSTOM_ENDPOINT' (($kp -join '.') + '=' + $val) $user $path $comp $sv
            }
        }
        $rec['providers'][[string]$provId] = $prec
    }
    $model = G $cfg 'model'
    if (($model -is [string]) -and $model.Contains('/')) {
        $mp = $model.Substring(0, $model.IndexOf('/'))
        if (-not $rec['providers'].Contains($mp)) { $rec['providers'][$mp] = [ordered]@{ endpoints = (NewList); npm = $null; models = (NewList) } }
    }
    if (((Has $cfg 'enabled_providers') -and ($null -ne $cfg['enabled_providers'])) -or ((Has $cfg 'disabled_providers') -and ($null -ne $cfg['disabled_providers']))) {
        $rec['provider_restriction'] = [ordered]@{ enabled_providers = (G $cfg 'enabled_providers'); disabled_providers = (G $cfg 'disabled_providers') }
    }
    $pols = $null
    if (IsL (G $cfg 'policies')) { $pols = $cfg['policies'] } elseif (IsD (G $cfg 'experimental')) { $pols = G $cfg['experimental'] 'policies' }
    if (IsL $pols) {
        $rec['policies'] = Take $pols 50
        foreach ($x in $pols) { if ((IsD $x) -and ([string](G $x 'action') -ceq 'provider.use') -and ([string](G $x 'effect') -ceq 'deny')) { $rec['provider_restriction'] = [ordered]@{ policies = $true } } }
    }
    $seenHash = New-Object 'System.Collections.Generic.HashSet[string]'
    $noMcp = [ordered]@{}
    foreach ($k in @($cfg.get_Keys())) { if ([string]$k -cne 'mcp') { $noMcp[[string]$k] = $cfg[$k] } }
    foreach ($it in (OcStrings $noMcp)) {
        $kp = $it[0]; $val = [string]$it[1]
        if ((-not $val) -or (IsRefValue $val)) { continue }
        $key = [string]$kp[$kp.Count - 1]
        if (RxIs $key '^[0-9]+$') { if ($kp.Count -gt 1) { $key = [string]$kp[$kp.Count - 2] } else { $key = '' } }
        $pats = (NewList)
        foreach ($spt in $SECRET_PATTERNS) { if ((-not (IsGenericPattern $spt[0])) -and ($spt[0] -ne 'DB connection string') -and (RxIs $val $spt[1])) { [void]$pats.Add($spt[0]) } }
        $byKey = ((RxIs $key $RX['OC_SECRET_KEY']) -and ($val.Length -ge 8) -and (-not $val.Trim().Contains(' ')) -and (InList @('provider', 'providers', 'server', 'enterprise', 'experimental', 'service') ([string]$kp[0])))
        $hsh = ShaShort $val
        if ((($pats.Count -gt 0) -or $byKey) -and $seenHash.Add($hsh)) {
            $ps = ''
            if ($pats.Count -gt 0) { $ps = PyR $pats }
            AddF 'OC_CONFIG_SECRET' (($kp -join '.') + ' = ' + (Mask $val) + ' ' + $ps) $user $path $comp $null ([ordered]@{ value_hash = $hsh })
        }
    }

    # --- MCP (V1: mcp.<ad>, V2: mcp.servers.<ad>) ---
    foreach ($s in (ExtractServers $cfg $comp $path 'opencode')) {
        $s['user'] = $user
        $s['secret_findings'] = ScanServerForSecrets $s
        $prev = $script:OcOpts.mcp_index[(PathKey $path) + '|' + [string]$s['name']]
        if (($null -ne $prev) -and ($null -ne (G $prev 'capabilities'))) { $s['capabilities'] = $prev['capabilities'] }
        elseif ($script:OcOpts.enumerate -and (-not (Truthy $s['disabled']))) { $s['capabilities'] = EnumerateServer $s $Timeout }
        $s['assessment'] = AssessServer $s
        AddMcpF $s
        [void](SanitizeServer $s)
        $target = ''
        if (Truthy $s['url']) { $target = PyS $s['url'] }
        else {
            $c0 = ''
            if (Truthy $s['command']) { $c0 = PyS $s['command'] }
            $tl = (NewList)
            [void]$tl.Add($c0)
            foreach ($a in $s['args']) { [void]$tl.Add([string]$a) }
            $target = $tl -join ' '
        }
        $tn = (NewList)
        foreach ($t in (GLst (G $s 'capabilities') 'tools')) { [void]$tn.Add((G $t 'name')) }
        [void]$rec['mcp_servers'].Add([ordered]@{ name = $s['name']; transport = $s['transport']; target = $target; disabled = $s['disabled']; env_keys = (SortedL (KeysOf $s['env']))
                header_keys = (SortedL (KeysOf $s['headers'])); risk = $s['assessment']['level']; tools = $tn })
        if (($scope -eq 'project') -and ($s['transport'] -eq 'stdio')) { [void]$rec['exec_surface'].Add((PF 'mcp:{0} -> {1}' $s['name'] (Cut $target 80))) }
    }
    $rawMcp = [ordered]@{}
    if (IsD (G $cfg 'mcp')) { $rawMcp = $cfg['mcp'] }
    if (IsD (G $rawMcp 'servers')) { $rawMcp = $rawMcp['servers'] }
    foreach ($sn in @($rawMcp.get_Keys())) {
        $oa = G $rawMcp[$sn] 'oauth'
        if (-not (IsD $oa)) { continue }
        foreach ($k in @('clientSecret', 'client_secret')) {
            $v = G $oa $k
            if (($v -is [string]) -and $v -and (-not (RxIs $v $RX['SUBST'])) -and (-not (RxIs $v $RX['ENV_REF']))) {
                AddF 'OC_CONFIG_SECRET' (PF 'mcp.{0}.oauth.{1} = {2}' $sn $k (Mask $v)) $user $path $comp $null ([ordered]@{ value_hash = (ShaShort $v) })
            }
        }
    }

    # --- plugin'ler ---
    $plist = (NewList)
    if (IsL (G $cfg 'plugins')) { $plist = AsL $cfg['plugins'] } elseif (IsL (G $cfg 'plugin')) { $plist = AsL $cfg['plugin'] }
    foreach ($pl in $plist) {
        $spec = $pl
        if (IsD $pl) { $spec = G $pl 'package' }
        if ($spec -isnot [string]) { continue }
        $local = ($spec.StartsWith('.') -or $spec.StartsWith('/') -or $spec.StartsWith('~') -or $spec.StartsWith('file:') -or (RxIs $spec '^[A-Za-z]:[\\/]'))
        $pinned = ($local -or (RxIs $spec '.@\d+\.\d+'))
        [void]$rec['plugins'].Add([ordered]@{ spec = $spec; local = $local; pinned = $pinned })
    }
    if ($rec['plugins'].Count -gt 0) {
        $specs = (NewList); $unp = (NewList)
        foreach ($x in $rec['plugins']) { [void]$specs.Add($x['spec']); if (-not $x['pinned']) { [void]$unp.Add($x['spec']) } }
        $tail = ''
        if ($unp.Count -gt 0) { $tail = '; surumu sabitlenmemis: ' + ((Take $unp 5) -join ', ') }
        AddF 'OC_PLUGIN_PRESENT' (PF '{0} plugin: {1}{2}' $rec['plugins'].Count ((Take $specs 8) -join ', ') $tail) $user $path $comp
        if ($scope -eq 'project') { [void]$rec['exec_surface'].Add('plugins: ' + ((Take $specs 5) -join ', ')) }
    }

    # --- uzak talimat / skill / referans ---
    $remote = (NewList)
    foreach ($key in @('instructions', 'skills')) {
        foreach ($it in (GLst $cfg $key)) {
            if ($it -is [string]) {
                [void]$rec['instructions'].Add($it)
                if (RxIs $it '^https?://') { [void]$remote.Add($key + ': ' + $it) }
            }
        }
    }
    $refs = G $cfg 'references'
    if (IsD $refs) { foreach ($rn in @($refs.get_Keys())) { if ((IsD $refs[$rn]) -and (Truthy (G $refs[$rn] 'repository'))) { [void]$remote.Add((PF 'references.{0}: repo {1}' $rn $refs[$rn]['repository'])) } } }
    if ($remote.Count -gt 0) { AddF 'OC_REMOTE_INSTRUCTIONS' ((Take $remote 6) -join ' | ') $user $path $comp }

    # --- sunucu ayarlari ---
    $srv = G $cfg 'server'
    if (IsD $srv) {
        $so = [ordered]@{}
        foreach ($k in @('hostname', 'port', 'mdns', 'mdnsDomain', 'cors')) { if (Has $srv $k) { $so[$k] = $srv[$k] } }
        $rec['server'] = $so
        $hn = ''
        if (Has $srv 'hostname') { $hn = PyS $srv['hostname'] }
        $mdns = G $srv 'mdns'
        if ((InList @('0.0.0.0', '::', '[::]') $hn) -or (($mdns -is [bool]) -and $mdns)) {
            AddF 'OC_SERVER_EXPOSED' (PF 'konfig: server.hostname={0} mdns={1} port={2}' (G $srv 'hostname') $mdns (G $srv 'port')) $user $path $comp 'high'
        }
        $wide = (NewList)
        foreach ($c in (GLst $srv 'cors')) { if (($c -is [string]) -and (($c -eq '*') -or (-not (RxIs $c '^https?://(localhost|127\.0\.0\.1)(:|/|$)')))) { [void]$wide.Add($c) } }
        if ($wide.Count -gt 0) {
            $sv = 'medium'
            if (InList $wide '*') { $sv = 'high' }
            AddF 'OC_SERVER_CORS' ('konfig: server.cors=' + (PyR (Take $wide 6))) $user $path $comp $sv
        }
    }

    # --- otomatik calisan komutlar: formatter / lsp / hook / command ---
    foreach ($key in @('formatter', 'lsp')) {
        foreach ($c in (OcCollectCommands (G $cfg $key))) {
            if (RxIs $c $RX['SUSPICIOUS_CMD']) { AddF 'AGENT_HOOK_SUSPICIOUS' ($key + ' komutu: ' + (Cut $c 200)) $user $path $comp }
            if ($scope -eq 'project') { [void]$rec['exec_surface'].Add($key + ': ' + (Cut $c 80)) }
        }
    }
    foreach ($c in (OcCollectCommands (G (G $cfg 'experimental') 'hook'))) {
        $fid = 'AGENT_HOOK_PRESENT'
        if (RxIs $c $RX['SUSPICIOUS_CMD']) { $fid = 'AGENT_HOOK_SUSPICIOUS' }
        AddF $fid ('experimental.hook: ' + (Cut $c 200)) $user $path $comp
        if ($scope -eq 'project') { [void]$rec['exec_surface'].Add('hook: ' + (Cut $c 80)) }
    }
    $cmds = [ordered]@{}
    if (IsD (G $cfg 'commands')) { $cmds = $cfg['commands'] } elseif (IsD (G $cfg 'command')) { $cmds = $cfg['command'] }
    foreach ($cn in @($cmds.get_Keys())) {
        $tmpl = G $cmds[$cn] 'template'
        if ($tmpl -is [string]) { OcCommandFindings $user $path ([string]$cn) (ShellInjections $tmpl) $scope }
    }
    if (($scope -eq 'project') -and ($rec['exec_surface'].Count -gt 0)) { AddF 'OC_PROJECT_CONFIG_EXEC' ((Take $rec['exec_surface'] 6) -join ' | ') $user $path $comp }
    return $rec
}
function OcLoadConfigFiles([string]$d) {
    $o = (NewList)
    foreach ($n in @('opencode.json', 'opencode.jsonc', 'config.json')) {
        $p = JP $d $n
        if (IsFile $p) { $data = ParseJson (SafeRead $p); if (IsD $data) { [void]$o.Add(@($p, $data)) } }
    }
    return ,$o
}
function OcMaskShare([string]$u) { return (Rx '(/(?:s|share)/)([\w-]{0,4})[\w-]*').Replace($u, '$1$2****') }
function OcRawDbScan([string]$db, [bool]$pii, $counts, $samples, $budget, $shares, $dirs) {
    # opencode.db (V2): sqlite surucusu olmadan ham metin taramasi (ana dosya + varsa -wal). Tablo/satir sayisi verilmez;
    # oturum sayisi 'ses_' kimliklerinden tahmin edilir. Paylasim baglantilari ve dizinler $shares / $dirs kumelerine eklenir.
    $rec = [ordered]@{ path = $db; size = (Human (New-Object System.IO.FileInfo($db)).Length); tables = [ordered]@{}; share_urls = (NewList); directories = (NewList); scan = 'raw'; session_ids_estimated = 0 }
    $ids = New-Object 'System.Collections.Generic.HashSet[string]'
    $myShares = New-Object 'System.Collections.Generic.HashSet[string]'
    $myDirs = New-Object 'System.Collections.Generic.HashSet[string]'
    try {
        foreach ($fp in @($db, ($db + '-wal'))) {
            if (-not (IsFile $fp)) { continue }
            $r = ChunkOpen $fp
            while ($null -ne ($t = ChunkNext $r 536870912)) {
                foreach ($m in (RxAll $t $RX['OC_SHARE_URL'])) { [void]$myShares.Add($m.Value) }
                foreach ($m in (RxAll $t '"(?:directory|worktree)"\s*:\s*"([^"]{2,300})"')) { [void]$myDirs.Add($m.Groups[1].Value) }
                foreach ($m in (RxAll $t '\bses_[A-Za-z0-9]{12,40}')) { [void]$ids.Add($m.Value) }
                if ($pii -and ($budget[0] -gt 0)) {
                    $part = $t
                    if ($r.carryLen -gt 0) { $part = $t.Substring($r.carryLen) }
                    $budget[0] = $budget[0] - $part.Length
                    PiiScanText $part ((BaseName $db) + ':raw') $counts $samples
                }
            }
            ChunkClose $r
        }
    } catch { $rec['error'] = Cut ([string]$_.Exception.Message) 200 }
    $masked = (NewList)
    foreach ($u in $myShares) { [void]$shares.Add($u); [void]$masked.Add((OcMaskShare $u)) }
    foreach ($x in $myDirs) { [void]$dirs.Add($x) }
    $rec['share_urls'] = UniqueSorted $masked
    $rec['directories'] = Take (SortedL $myDirs) 100
    $rec['session_ids_estimated'] = $ids.Count
    return $rec
}
function MergeStats([string]$path, $st) {
    $o = [ordered]@{ path = $path }
    foreach ($k in @($st.get_Keys())) { $o[$k] = $st[$k] }
    return $o
}
function OcScanData([string]$user, $d) {
    $data = [string]$d['data']
    $rec = [ordered]@{ path = $data; exists = (IsDir $data); sessions = 0; session_dirs = (NewList); shared = (NewList); storage = $null; db = $null; snapshot = $null
        logs = $null; log_secret_hits = 0; pii = $null; last_activity = $null }
    if (-not $rec['exists']) { return $rec }
    $counts = [ordered]@{}; $samples = [ordered]@{}
    $budget = @([int64]$PiiMaxMb * 1048576)
    $dirs = New-Object 'System.Collections.Generic.HashSet[string]'
    $shares = New-Object 'System.Collections.Generic.HashSet[string]'
    $newest = [datetime]::MinValue
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    foreach ($root in @((JP $data 'storage'), (JP $data 'project'))) {
        if (-not (IsDir $root)) { continue }
        $st = DirStats $root
        if ($null -eq $rec['storage']) { $rec['storage'] = MergeStats $root $st }
        else { $rec['storage']['files'] = $rec['storage']['files'] + $st['files']; $rec['storage']['bytes'] = $rec['storage']['bytes'] + $st['bytes'] }
        $n = 0
        foreach ($fp in (WalkFiles $root)) {
            if ((-not $fp.EndsWith('.json')) -or ($n -gt 20000)) { continue }
            try {
                $fi = New-Object System.IO.FileInfo($fp)
                if ($fi.Length -gt 2000000) { continue }
                if ($fi.LastWriteTime -gt $newest) { $newest = $fi.LastWriteTime }
            } catch { continue }
            $n++
            $txt = [string](SafeRead $fp 2000000)
            foreach ($m in (RxAll $txt $RX['OC_SHARE_URL'])) { [void]$shares.Add($m.Value) }
            if (((DirName $fp) + $sep).Contains($sep + 'session')) {
                $j = ParseJson $txt
                if ((IsD $j) -and ((Truthy (G $j 'id')) -or (Truthy (G $j 'title')))) {
                    $rec['sessions'] = $rec['sessions'] + 1
                    if ((G $j 'directory') -is [string]) { [void]$dirs.Add($j['directory']) }
                }
            }
        }
        if ($PiiScan) { PiiScanPath $root 20971520 $counts $samples $budget }
    }
    $db = JP $data 'opencode.db'
    if ((UnderPath $data $script:HomeMe) -and $env:OPENCODE_DB) { $db = $env:OPENCODE_DB }
    $dbBytes = [int64]0
    if (IsFile $db) {
        $rec['db'] = OcRawDbScan $db ([bool]$PiiScan) $counts $samples $budget $shares $dirs
        $rec['sessions'] = $rec['sessions'] + [int]$rec['db']['session_ids_estimated']
        $fi = New-Object System.IO.FileInfo($db)
        $dbBytes = $fi.Length
        if ($fi.LastWriteTime -gt $newest) { $newest = $fi.LastWriteTime }
    }
    $sn = JP $data 'snapshot'
    if (IsDir $sn) { $rec['snapshot'] = MergeStats $sn (DirStats $sn) }
    $lg = JP $data 'log'
    if (IsDir $lg) {
        $rec['logs'] = MergeStats $lg (DirStats $lg)
        $hits = (NewList)
        $logs = @(Get-ChildItem -LiteralPath $lg -Filter '*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 5)
        foreach ($lf in $logs) {
            if ($null -eq $lf) { continue }
            $txt = ReadTail $lf.FullName 3000000
            foreach ($hh in (ScanTextForSecrets $txt)) { [void]$hits.Add((PF '{0}: {1} {2}' $lf.Name $hh['pattern'] $hh['value_masked'])) }
        }
        $rec['log_secret_hits'] = $hits.Count
        if ($hits.Count -gt 0) { AddF 'OC_LOG_SECRETS' (PF '{0} isabet: {1}' $hits.Count ((Take $hits 4) -join ' | ')) $user $lg 'OpenCode log' }
    }
    $rec['session_dirs'] = Take (SortedL $dirs) 100
    $ms = (NewList)
    foreach ($u in $shares) { [void]$ms.Add((OcMaskShare $u)) }
    $rec['shared'] = SortedL $ms
    if ($newest -ne [datetime]::MinValue) { $rec['last_activity'] = FmtTime $newest }
    $total = $dbBytes
    if ($null -ne $rec['storage']) { $total += [int64]$rec['storage']['bytes'] }
    if (($rec['sessions'] -gt 0) -or ($total -gt 0)) {
        AddF 'DATA_TRANSCRIPTS_PRESENT' (PF 'OpenCode: {0} oturum, {1}, {2} proje dizini, snapshot={3}, son={4}' $rec['sessions'] (Human $total) $dirs.Count (G $rec['snapshot'] 'size') $rec['last_activity']) $user $data 'OpenCode veri'
    }
    if ($shares.Count -gt 0) { AddF 'OC_SESSION_SHARED' (PF '{0} paylasim baglantisi: {1}' $shares.Count ((Take $rec['shared'] 5) -join ', ')) $user $data 'OpenCode veri' }
    if ($PiiScan) {
        $rec['pii'] = [ordered]@{ counts = $counts; samples_masked = $samples }
        $crit = [ordered]@{}; $sm = [ordered]@{}
        foreach ($k in @($counts.get_Keys())) { if (InList @('TCKN', 'IBAN_TR', 'PAN') $k) { $crit[$k] = $counts[$k]; if ($samples.Contains($k)) { $sm[$k] = $samples[$k] } else { $sm[$k] = (NewList) } } }
        if ((DCount $crit) -gt 0) { AddF 'DATA_PII_IN_TRANSCRIPTS' (PF 'OpenCode oturum verisi: {0}' $crit) $user $data 'OpenCode veri' $null ([ordered]@{ pii_counts = $counts; samples_masked = $sm }) }
    }
    return $rec
}
function WorldAclNote($info) {
    $wa = (NewList)
    foreach ($ace in (AsL (G $info 'acl'))) { foreach ($ws in $script:WorldSids) { if (([string]$ace).StartsWith($ws + ':Allow')) { [void]$wa.Add([string]$ace) } } }
    if ($script:IsWin) { return ('acl=' + ((Take $wa 3) -join ' | ')) }
    return (PF 'mode={0}' (G $info 'mode'))
}
function OcAuthStores([string]$user, $d) {
    $out = [ordered]@{ auth = $null; mcp_auth = $null; service = $null }
    $ap = JP $d['data'] 'auth.json'
    $provs = [ordered]@{}
    if (IsFile $ap) {
        $info = FilePerms $ap
        $data = ParseJson (SafeRead $ap)
        if (IsD $data) { foreach ($k in @($data.get_Keys())) { if (IsD $data[$k]) { $provs[[string]$k] = (G $data[$k] 'type') } else { $provs[[string]$k] = '?' } } }
        $out['auth'] = [ordered]@{ path = $ap; mode = (G $info 'mode'); world_readable = (G $info 'world_readable'); mtime = (G $info 'mtime'); providers = $provs }
        if (Truthy (G $info 'world_readable')) { AddF 'CRED_FILE_WORLD_READABLE' (PF 'OpenCode auth.json {0} saglayicilar={1}' (WorldAclNote $info) $provs) $user $ap 'OpenCode auth' }
        else {
            $pl = (NewList)
            foreach ($k in @($provs.get_Keys())) { [void]$pl.Add((PF '{0}({1})' $k $provs[$k])) }
            AddF 'OC_AUTH_STORE' ('saglayicilar: ' + ($pl -join ', ')) $user $ap 'OpenCode auth'
        }
    }
    $mp = JP $d['data'] 'mcp-auth.json'
    if (IsFile $mp) {
        $info = FilePerms $mp
        $data = ParseJson (SafeRead $mp)
        $srvNames = (NewList)
        if (IsD $data) { $srvNames = SortedL (KeysOf $data) }
        $out['mcp_auth'] = [ordered]@{ path = $mp; mode = (G $info 'mode'); world_readable = (G $info 'world_readable'); servers = $srvNames }
        if (Truthy (G $info 'world_readable')) { AddF 'CRED_FILE_WORLD_READABLE' (PF 'OpenCode mcp-auth.json {0} sunucular={1}' (WorldAclNote $info) $srvNames) $user $mp 'OpenCode MCP OAuth' }
        else { AddF 'OC_AUTH_STORE' ("MCP OAuth token'lari: " + ($srvNames -join ', ')) $user $mp 'OpenCode MCP OAuth' }
    }
    $svc = [ordered]@{}
    foreach ($pair in @(@('config', (JP $d['config'] 'service.json')), @('state', (JP $d['state'] 'service.json')))) {
        $sp = [string]$pair[1]
        if (-not (IsFile $sp)) { continue }
        $data = ParseJson (SafeRead $sp)
        if (-not (IsD $data)) { continue }
        $info = FilePerms $sp
        $pwSet = $null
        if (Has $data 'password') { $pwSet = (Truthy $data['password']) }
        $svc[$pair[0]] = [ordered]@{ path = $sp; mode = (G $info 'mode'); world_readable = (G $info 'world_readable'); hostname = (G $data 'hostname'); port = (G $data 'port'); cors = (G $data 'cors')
            env_keys = (SortedL (KeysOf (G $data 'env'))); password_set = $pwSet; keys = (SortedL (KeysOf $data)) }
        $hn = ''
        if (Has $data 'hostname') { $hn = PyS $data['hostname'] }
        if (InList @('0.0.0.0', '::', '[::]') $hn) { AddF 'OC_SERVER_EXPOSED' (PF 'servis ayari: hostname={0} port={1}' (G $data 'hostname') (G $data 'port')) $user $sp 'OpenCode servis' 'high' }
        $cors = G $data 'cors'
        $cl = (NewList)
        if ($cors -is [string]) { foreach ($x in $cors.Split(',')) { [void]$cl.Add($x) } } elseif (IsL $cors) { $cl = AsL $cors }
        $star = $false
        foreach ($c in $cl) { if ((PyS $c).Trim() -eq '*') { $star = $true } }
        if ($star) { AddF 'OC_SERVER_CORS' ('servis ayari: cors=' + (PyR $cl)) $user $sp 'OpenCode servis' }
        if (Truthy (G $info 'world_readable')) {
            $hasSecret = $false
            foreach ($it in (OcStrings $data)) { if (RxIs (($it[0]) -join '.') $RX['OC_SECRET_KEY']) { $hasSecret = $true; break } }
            if ($hasSecret) { AddF 'CRED_FILE_WORLD_READABLE' ('OpenCode service.json (sunucu parolasi) ' + (WorldAclNote $info)) $user $sp 'OpenCode servis' }
        }
    }
    if ((DCount $svc) -gt 0) { $out['service'] = $svc }
    $out['providers_authenticated'] = SortedL (KeysOf $provs)
    return $out
}
function OcFlag($tokens, [string]$name) {
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $t = [string]$tokens[$i]
        if (($t -ceq $name) -and (($i + 1) -lt $tokens.Count)) { return [string]$tokens[$i + 1] }
        if ($t.StartsWith($name + '=')) { return $t.Substring($name.Length + 1) }
    }
    return $null
}
function OcProcesses {
    $out = (NewList)
    $self = SelfPids
    $valued = @('--port', '--hostname', '--cors', '--server', '--model', '-m', '--agent', '--session', '-s', '--prompt', '-p', '--log-level', '--mdns-domain', '--format', '--file', '-f')
    $all = ListProcs
    foreach ($p in $all) {
        $cmd = [string]$p['cmdline']
        if ((-not $cmd) -or ($self -contains [int]$p['pid']) -or (-not (RxIs $cmd $RX['OC_PROC'])) -or (RxIs $cmd 'ai_endpoint_inventory|mcp_discovery')) { continue }
        $toks = @($cmd.Trim() -split '\s+')
        $idx = 0
        for ($i = 0; $i -lt $toks.Count; $i++) { if (RxIs (' ' + $toks[$i].Trim('"', "'") + ' ') $RX['OC_PROC']) { $idx = $i; break } }
        $pargs = (NewList)
        for ($i = $idx + 1; $i -lt $toks.Count; $i++) { [void]$pargs.Add($toks[$i]) }
        $sub = 'tui'
        for ($i = 0; $i -lt $pargs.Count; $i++) {
            $a = [string]$pargs[$i]
            if ((-not $a.StartsWith('-')) -and (-not (($i -gt 0) -and (InList $valued $pargs[$i - 1])))) { $sub = $a; break }
        }
        $port = OcFlag $pargs '--port'
        $portNum = $null
        if ($port -and (RxIs $port '^[0-9]+$')) { $portNum = [int]$port }
        $corsL = (NewList)
        for ($i = 1; $i -lt $pargs.Count; $i++) { if ([string]$pargs[$i - 1] -ceq '--cors') { [void]$corsL.Add([string]$pargs[$i]) } }
        $rec = [ordered]@{ pid = $p['pid']; ppid = $p['ppid']; user = $p['user']; started = $p['started']; cmdline = (Cut (RedactCmdline $cmd) 400); subcommand = $sub
            hostname = (OcFlag $pargs '--hostname'); port = $portNum; mdns = (InList $pargs '--mdns'); cors = $corsL; auto = (InList $pargs '--auto')
            remote_pair = (($sub -ceq 'pair') -and (InList $pargs '--remote')); server_url = (OcFlag $pargs '--server'); password_env = $null }
        [void]$out.Add($rec)
        $who = ''
        if (Truthy $p['user']) { $who = PyS $p['user'] }
        if ($rec['auto']) { AddF 'OC_AUTO_MODE' (PF 'pid {0}: {1}' $rec['pid'] (Cut $rec['cmdline'] 160)) $who 'process' 'OpenCode proses' }
        if ($rec['remote_pair'] -or (RxIs $cmd '(?i)opentunnel')) { AddF 'OC_REMOTE_TUNNEL' (PF 'pid {0}: {1}' $rec['pid'] (Cut $rec['cmdline'] 160)) $who 'process' 'OpenCode proses' }
        if (((Truthy $rec['hostname']) -and (-not (InList @('127.0.0.1', 'localhost', '::1') $rec['hostname']))) -or $rec['mdns']) {
            AddF 'OC_SERVER_EXPOSED' (PF 'pid {0}: hostname={1} mdns={2} port={3} parola_env={4}' $rec['pid'] $rec['hostname'] $rec['mdns'] $rec['port'] $rec['password_env']) $who 'process' 'OpenCode proses'
        }
        if (InList $corsL '*') { AddF 'OC_SERVER_CORS' (PF 'pid {0}: --cors *' $rec['pid']) $who 'process' 'OpenCode proses' }
    }
    foreach ($p in $all) {
        $cmd = [string]$p['cmdline']
        if ($cmd -and (RxIs $cmd '(?i)(^|[\\/\s])opentunnel(\.exe)?(\s|$)') -and (-not ($self -contains [int]$p['pid']))) {
            $who = ''
            if (Truthy $p['user']) { $who = PyS $p['user'] }
            AddF 'OC_REMOTE_TUNNEL' (PF 'pid {0}: {1}' $p['pid'] (Cut (RedactCmdline $cmd) 160)) $who 'process' 'OpenTunnel'
        }
    }
    return ,$out
}
function OcProbe([int]$port) {
    # Sadece GET istekleri: saglik/kimlik ucu, OpenAPI dokumani ve oturum listesi. Hicbir komut/istem gonderilmez.
    $origin = 'https://aiinv-probe.invalid'
    $res = [ordered]@{ reachable = $false; identified = $false; auth_required = $null; version = $null; endpoints = [ordered]@{}; cors_allows_foreign_origin = $false; sessions_readable = $null }
    foreach ($path in @('/global/health', '/api/info', '/doc', '/session', '/api/session')) {
        $r = HttpReq 'GET' ('http://127.0.0.1:{0}{1}' -f $port, $path) ([ordered]@{ Origin = $origin; Accept = 'application/json' }) $null 2.5 300000
        if ($null -eq $r) { continue }
        $st = [int]$r['status']; $hd = $r['headers']; $body = [string]$r['body']
        $res['reachable'] = $true
        $res['endpoints'][$path] = $st
        $acao = [string]$hd['access-control-allow-origin']
        if (($acao -eq '*') -or ($acao -eq $origin)) { $res['cors_allows_foreign_origin'] = $true }
        if ($st -eq 401) {
            if ($null -eq $res['auth_required']) { $res['auth_required'] = $true }
            if (([string]$hd['www-authenticate']).ToLowerInvariant().Contains('opencode')) { $res['identified'] = $true }
        } elseif ($st -eq 200) {
            $j = ParseJson $body
            $ident = $false
            if (($path -eq '/global/health') -and (IsD $j) -and ((Has $j 'healthy') -or (Has $j 'version'))) { $ident = $true }
            elseif (($path -eq '/api/info') -and (IsD $j) -and ((Has $j 'version') -or (Has $j 'pid') -or (Has $j 'urls') -or (Has $j 'ready'))) { $ident = $true }
            elseif (($path -eq '/doc') -and (IsD $j) -and (Has $j 'openapi') -and $body.ToLowerInvariant().Contains('opencode')) { $ident = $true }
            elseif (($path -eq '/session') -or ($path -eq '/api/session')) {
                $lst = $null
                if (IsL $j) { $lst = AsL $j }
                elseif (IsD $j) { $cand = G $j 'data'; if (Has $j 'items') { $cand = $j['items'] }; if (IsL $cand) { $lst = AsL $cand } }
                if (($null -ne $lst) -and (($lst.Count -eq 0) -or ((IsD $lst[0]) -and (Has $lst[0] 'id')))) { $res['sessions_readable'] = $lst.Count }
            }
            if ($ident) {
                $res['identified'] = $true
                $res['auth_required'] = $false
                if (Truthy (G $j 'version')) { $res['version'] = PyS $j['version'] }
            }
        }
    }
    return $res
}
function OcServers($procs, $extraPorts) {
    $socks = ListPorts
    $ocPids = @{}
    $cand = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($x in $OC_DEFAULT_PORTS) { [void]$cand.Add([int]$x) }
    foreach ($x in $extraPorts) { if ($x) { [void]$cand.Add([int]$x) } }
    foreach ($p in $procs) { $ocPids[[string]$p['pid']] = $true; if (Truthy $p['port']) { [void]$cand.Add([int]$p['port']) } }
    $byPort = @{}
    foreach ($s in $socks) {
        $port = [int]$s['port']
        $owned = ((($null -ne $s['pid']) -and $ocPids.ContainsKey([string]$s['pid'])) -or (RxIs (' ' + [string]$s['process'] + ' ') $RX['OC_PROC']))
        if ((-not $owned) -and (-not $cand.Contains($port))) { continue }
        $addr = PyS $s['addr']
        $loop = ((InList @('127.0.0.1', '::1', 'localhost') $addr) -or $addr.StartsWith('127.'))
        $cur = $byPort[$port]
        if (($null -eq $cur) -or ($cur['loopback_only'] -and (-not $loop))) {
            $prevOwned = $false
            if ($null -ne $cur) { $prevOwned = [bool]$cur['owned_by_opencode_process'] }
            $byPort[$port] = [ordered]@{ port = $port; addr = $s['addr']; pid = $s['pid']; process = $s['process']; owned_by_opencode_process = ($owned -or $prevOwned); loopback_only = $loop }
        } elseif ($owned) { $cur['owned_by_opencode_process'] = $true }
    }
    if (($socks.Count -eq 0) -and $Probe) {
        # soket listesi alinamadiysa aday portlari dogrudan yokla
        foreach ($port in $cand) { $byPort[[int]$port] = [ordered]@{ port = [int]$port; addr = '?'; pid = $null; process = $null; owned_by_opencode_process = $false; loopback_only = $true } }
    }
    $out = (NewList)
    $portList = New-Object 'System.Collections.Generic.List[int]'
    foreach ($k in @($byPort.get_Keys())) { $portList.Add([int]$k) }
    $portList.Sort()
    foreach ($port in $portList) {
        $rec = $byPort[$port]
        $pr = [ordered]@{}
        if ($Probe) {
            $rec['probe'] = OcProbe ([int]$port)
            $pr = $rec['probe']
            if ((-not $pr['reachable']) -and ([string]$rec['addr'] -eq '?')) { continue }
        }
        $ident = [bool](G $pr 'identified')
        $isOc = ($rec['owned_by_opencode_process'] -or $ident)
        $rec['confirmed_opencode'] = [bool]$isOc
        [void]$out.Add($rec)
        $vs = ''
        if (Truthy (G $pr 'version')) { $vs = ' surum=' + (PyS $pr['version']) }
        $ev = PF '{0}:{1} pid={2}{3}' $rec['addr'] $port $rec['pid'] $vs
        if (-not $isOc) { continue }   # aday port ama OpenCode oldugu dogrulanamadi
        $pth = 'port:' + [string]$port
        $ar = G $pr 'auth_required'
        $unauth = ($ident -and ($ar -is [bool]) -and (-not $ar))
        if (-not $rec['loopback_only']) { AddF 'OC_SERVER_EXPOSED' ('dinliyor: ' + $ev) '' $pth 'OpenCode sunucu' }
        if ($unauth) {
            $sv = $null
            if ($rec['loopback_only']) { $sv = 'high' }
            AddF 'OC_SERVER_UNAUTH' (PF '{0} parolasiz yanit veriyor; okunabilir oturum={1} uclar={2}' $ev (G $pr 'sessions_readable') (G $pr 'endpoints')) '' $pth 'OpenCode sunucu' $sv
        }
        if (Truthy (G $pr 'cors_allows_foreign_origin')) { AddF 'OC_SERVER_CORS' ($ev + " yabanci Origin'e Access-Control-Allow-Origin donuyor") '' $pth 'OpenCode sunucu' }
        if ($rec['loopback_only'] -and (-not $unauth)) {
            $pw = ''
            if (Truthy $ar) { $pw = ', parola korumali' }
            AddF 'OC_SERVER_RUNNING' ($ev + ' (yalnizca loopback' + $pw + ')') '' $pth 'OpenCode sunucu'
        }
    }
    return ,$out
}
function OcEnv($userHomes) {
    $out = [ordered]@{ process_env = [ordered]@{}; shell_rc = (NewList) }
    $me = $script:Me
    foreach ($k in $OC_ENV_INTEREST) {
        $v = [Environment]::GetEnvironmentVariable([string]$k)
        if ($null -eq $v) { continue }
        if (RxIs $k 'PASSWORD|TOKEN|KEY') { $out['process_env'][[string]$k] = Mask $v }
        elseif (($k -eq 'OPENCODE_CONFIG_CONTENT') -or ($k -eq 'OPENCODE_PERMISSION')) { $out['process_env'][[string]$k] = ('({0} karakter JSON)' -f $v.Length) }
        else { $out['process_env'][[string]$k] = Cut $v 300 }
    }
    $overrides = @('OPENCODE_PERMISSION', 'OPENCODE_CONFIG_CONTENT', 'OPENCODE_CONFIG', 'OPENCODE_CONFIG_DIR', 'OPENCODE_MODELS_URL', 'OPENTUNNEL_API')
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        foreach ($rel in $SHELL_RC) {
            foreach ($p in (Glob (JP $h $rel))) {
                $txt = [string](SafeRead $p 2000000)
                foreach ($m in (RxAll $txt '(?im)^\s*(?:export\s+|set\s+-g?x\s+|\$env:|setx\s+)?((?:OPENCODE|OPENTUNNEL)_[A-Z0-9_]+)\s*[=\s]\s*["'']?([^"''\n#]*)')) {
                    $var = $m.Groups[1].Value; $val = $m.Groups[2].Value.Trim()
                    $shown = Cut $val 200
                    if (RxIs $var 'PASSWORD|TOKEN|KEY') { $shown = Mask $val }
                    [void]$out['shell_rc'].Add([ordered]@{ user = $user; path = $p; var = $var; value = $shown })
                    if (($var -ceq 'OPENCODE_AUTO_SHARE') -and (-not (InList @('', '0', 'false', 'no') $val.ToLowerInvariant()))) { AddF 'OC_SHARE_AUTO' (PF '{0}={1} (shell profili)' $var $val) $user $p 'OpenCode env' }
                    elseif (InList $overrides $var) { AddF 'OC_ENV_OVERRIDE' (PF '{0}={1} (shell profili)' $var (Cut $val 120)) $user $p 'OpenCode env' }
                }
                foreach ($m in (RxAll $txt '(?im)^[^#\n]*\bopencode\b[^\n|;&]*\s--auto\b[^\n]*')) { AddF 'OC_AUTO_MODE' ('shell profili: ' + (Cut $m.Value.Trim() 160)) $user $p 'OpenCode env' }
            }
        }
    }
    $as = [string]$env:OPENCODE_AUTO_SHARE
    if (-not (InList @('', '0', 'false', 'no') $as.ToLowerInvariant())) { AddF 'OC_SHARE_AUTO' (PF 'OPENCODE_AUTO_SHARE={0} (oturum ortami)' $as) $me 'process-env' 'OpenCode env' }
    foreach ($k in $overrides) {
        $v = [Environment]::GetEnvironmentVariable($k)
        if (-not $v) { continue }
        $shown = Cut $v 120
        if ($k -eq 'OPENCODE_CONFIG_CONTENT') { $shown = ('({0} karakter)' -f $v.Length) }
        AddF 'OC_ENV_OVERRIDE' (PF '{0}={1} (oturum ortami)' $k $shown) $me 'process-env' 'OpenCode env'
    }
    return $out
}
function OcInstalls($userHomes) {
    $cands = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($b in @('opencode', 'opencode2', 'opencode-cli')) {
        $p = Which $b
        if ($p) { $cands[(PathKey (RealPath $p))] = [ordered]@{ path = $p; source = 'PATH'; user = $script:Me; realpath = (RealPath $p) } }
    }
    $rels = @('.opencode/bin/opencode', '.bun/bin/opencode', '.local/bin/opencode', '.npm-global/bin/opencode', '.volta/bin/opencode', 'AppData/Roaming/npm/opencode.cmd', 'scoop/shims/opencode.exe', '.opencode/bin/opencode.exe')
    foreach ($uh in $userHomes) {
        foreach ($rel in $rels) {
            $p = JP ([string]$uh[1]) $rel
            if ((IsFile $p) -or (IsDir $p)) { $k = PathKey (RealPath $p); if (-not $cands.Contains($k)) { $cands[$k] = [ordered]@{ path = $p; source = 'home'; user = [string]$uh[0]; realpath = (RealPath $p) } } }
        }
    }
    if (-not $script:IsWin) {
        foreach ($p in @('/usr/local/bin/opencode', '/opt/homebrew/bin/opencode', '/usr/bin/opencode', '/home/linuxbrew/.linuxbrew/bin/opencode')) {
            if (IsFile $p) { $k = PathKey (RealPath $p); if (-not $cands.Contains($k)) { $cands[$k] = [ordered]@{ path = $p; source = 'system'; user = ''; realpath = (RealPath $p) } } }
        }
    }
    $out = (NewList)
    foreach ($k in @($cands.get_Keys())) {
        $c = $cands[$k]
        $method = OcInstallMethod $c['path']
        $ver = OcPkgVersion $c['path']
        # yalnizca calisan hesabin PATH'indeki binary calistirilir (baska profildeki dosyalar calistirilmaz)
        if ((-not $ver) -and ($c['source'] -eq 'PATH')) { $ver = VersionOf $c['path'] }
        $rec = [ordered]@{ path = $c['path']; source = $c['source']; user = $c['user']; realpath = $c['realpath']; method = $method; version = $ver; vulnerabilities = (NewList) }
        $vt = OcVerTuple $ver
        if ($null -ne $vt) {
            $vulns = (NewList)
            if ((VerCmp $vt @(1, 0, 216)) -lt 0) { [void]$vulns.Add(@('CVE-2026-22812', 'kimlik dogrulamasiz yerel HTTP sunucusu uzerinden komut calistirma', '1.0.216')) }
            if (((VerCmp $vt @(1, 14, 30)) -ge 0) -and ((VerCmp $vt @(1, 18, 21)) -le 0) -and (InList @('npm', 'pnpm', 'bun', 'unknown') $method)) {
                [void]$vulns.Add(@('GHSA-632h-h47v-g4x4', '/global/upgrade uzerinden RCE (yalnizca npm/pnpm/bun kurulumlari)', '1.18.22'))
            }
            foreach ($v in $vulns) {
                [void]$rec['vulnerabilities'].Add([ordered]@{ id = $v[0]; fixed_in = $v[2]; description = $v[1] })
                AddF 'OC_VULNERABLE_VERSION' (PF '{0}: surum {1} (kurulum: {2}) - {3}; duzeltme: >= {4}' $v[0] $ver $method $v[1] $v[2]) $c['user'] $c['path'] (PF 'OpenCode {0}' $ver) $null ([ordered]@{ vuln_id = $v[0]; fixed_in = $v[2] })
            }
        }
        AddF 'OC_INSTALLED' (PF 'surum={0} kurulum={1} yol={2}' $ver $method $c['realpath']) $c['user'] $c['path'] 'OpenCode'
        [void]$out.Add($rec)
    }
    $desktop = (NewList)
    foreach ($uh in $userHomes) {
        $h = [string]$uh[1]
        if ($script:IsWin) {
            foreach ($p in (Concat (Glob (JP (LocalAD $h) 'Programs/*pen*ode*')) (Glob (JP (Roam $h) 'ai.opencode*')))) { if (IsDir $p) { [void]$desktop.Add($p) } }
        } else {
            foreach ($p in (Concat (Glob (JP $h '.local/share/applications/*opencode*.desktop')) (Glob (JP $h '.config/ai.opencode*')))) { [void]$desktop.Add($p) }
        }
    }
    if (-not $script:IsWin) {
        foreach ($p in (Glob '/usr/share/applications/*opencode*.desktop')) { [void]$desktop.Add($p) }
        if (IsDir '/opt/OpenCode') { [void]$desktop.Add('/opt/OpenCode') }
    }
    foreach ($p in $desktop) {
        [void]$out.Add([ordered]@{ path = $p; source = 'desktop'; user = ''; realpath = $p; method = 'desktop-app'; version = $null; vulnerabilities = (NewList) })
        AddF 'OC_INSTALLED' ('masaustu uygulamasi: ' + $p) '' $p 'OpenCode Desktop'
    }
    return ,$out
}
function OcManaged {
    $out = [ordered]@{ dirs = (NewList); configs = (NewList); extensions = (NewList); sources = (NewList) }
    $d = '/etc/opencode'
    if ($script:IsWin) { $pd = $env:ProgramData; if (-not $pd) { $pd = 'C:\ProgramData' }; $d = JP $pd 'opencode' }
    if ($OcSystemDir) { $d = $OcSystemDir }
    [void]$out['dirs'].Add([ordered]@{ path = $d; exists = (IsDir $d) })
    if (IsDir $d) {
        foreach ($pc in (OcLoadConfigFiles $d)) {
            [void]$out['configs'].Add((OcAnalyzeConfig $pc[1] ([string]$pc[0]) 'managed' '(sistem)'))
            [void]$out['sources'].Add([string]$pc[0])
        }
        [void]$out['extensions'].Add((OcScanExtDir $d 'managed' '(sistem)'))
    }
    if ($script:IsWin) {
        $raw = RegVal 'HKLM:\SOFTWARE\Policies\opencode' 'Config'
        if ($raw -is [string]) {
            $cfg = ParseJson $raw.Trim()
            if (IsD $cfg) {
                [void]$out['configs'].Add((OcAnalyzeConfig $cfg 'HKLM\SOFTWARE\Policies\opencode\Config' 'managed' '(GPO)'))
                [void]$out['sources'].Add('HKLM\SOFTWARE\Policies\opencode')
            }
        }
    }
    return $out
}
function CollectOpencode($userHomes) {
    $out = [ordered]@{ present = $false; installs = (NewList); managed = $null; users = (NewList); env = $null; processes = (NewList); servers = (NewList); summary = [ordered]@{} }
    $mark = $script:FND.Count
    $out['installs'] = OcInstalls $userHomes
    $out['managed'] = OcManaged
    $ports = (NewList)
    $projKeys = @('mcp', 'permission', 'permissions', 'provider', 'providers', 'agent', 'agents', 'plugin', 'plugins', 'model', 'share', 'instructions')
    foreach ($uh in $userHomes) {
        $user = [string]$uh[0]; $h = [string]$uh[1]
        $d = OcDirs $h
        $u = [ordered]@{ user = $user; dirs = $d; configs = (NewList); extensions = (NewList); project_configs = (NewList); auth = $null; data = $null }
        foreach ($pc in (OcLoadConfigFiles $d['config'])) { [void]$u['configs'].Add((OcAnalyzeConfig $pc[1] ([string]$pc[0]) 'global' $user)) }
        [void]$u['extensions'].Add((OcScanExtDir $d['config'] 'global' $user))
        $legacy = JP $d['data'] 'opencode.jsonc'
        if (IsFile $legacy) { $cfg = ParseJson (SafeRead $legacy); if (IsD $cfg) { [void]$u['configs'].Add((OcAnalyzeConfig $cfg $legacy 'global' $user)) } }
        if (SamePath $h $script:HomeMe) {
            # ortam degiskeni ile verilen ek konfigler yalnizca calisan hesap icin bilinir
            $cp = $env:OPENCODE_CONFIG
            if ($cp -and (IsFile $cp)) { $cfg = ParseJson (SafeRead $cp); if (IsD $cfg) { [void]$u['configs'].Add((OcAnalyzeConfig $cfg $cp 'custom' $user)) } }
            $cdir = $env:OPENCODE_CONFIG_DIR
            if ($cdir -and (IsDir $cdir)) {
                foreach ($pc in (OcLoadConfigFiles $cdir)) { [void]$u['configs'].Add((OcAnalyzeConfig $pc[1] ([string]$pc[0]) 'custom' $user)) }
                [void]$u['extensions'].Add((OcScanExtDir $cdir 'custom' $user))
            }
            foreach ($var in @('OPENCODE_CONFIG_CONTENT', 'OPENCODE_PERMISSION')) {
                $raw = [Environment]::GetEnvironmentVariable($var)
                if (-not $raw) { continue }
                $cfg = ParseJson $raw
                if (($var -eq 'OPENCODE_PERMISSION') -and ($null -ne $cfg)) { $cfg = [ordered]@{ permission = $cfg } }
                if (IsD $cfg) { [void]$u['configs'].Add((OcAnalyzeConfig $cfg ('env:' + $var) 'inline' $user)) }
            }
        }
        if ($ScanProjects) {
            foreach ($node in (ProjTree $h)) {
                if (UnderPath $node.dir $d['config']) { continue }
                $od = JP $node.dir '.opencode'
                if ((IsDir $od) -and (-not (UnderPath $od $d['config']))) {
                    foreach ($pc in (OcLoadConfigFiles $od)) { [void]$u['project_configs'].Add((OcAnalyzeConfig $pc[1] ([string]$pc[0]) 'project' $user)) }
                    $ext = OcScanExtDir $od 'project' $user
                    if (($ext['plugins'].Count + $ext['tools'].Count + $ext['agents'].Count + $ext['commands'].Count + $ext['skills'].Count) -gt 0) {
                        [void]$u['extensions'].Add($ext)
                        if (($ext['plugins'].Count -gt 0) -or ($ext['tools'].Count -gt 0)) {
                            AddF 'OC_PROJECT_CONFIG_EXEC' (PF 'proje .opencode dizininde kod: plugin={0} tool={1}' $ext['plugins'].Count $ext['tools'].Count) $user $od 'OpenCode (project)'
                        }
                    }
                }
                foreach ($n in @('opencode.json', 'opencode.jsonc')) {
                    $p = JP $node.dir $n
                    if (-not (IsFile $p)) { continue }
                    $cfg = ParseJson (SafeRead $p)
                    if (-not (IsD $cfg)) { continue }
                    $isOc = ((Has $cfg '$schema') -and (PyS $cfg['$schema']).Contains('opencode'))
                    foreach ($k in $projKeys) { if (Has $cfg $k) { $isOc = $true; break } }
                    if ($isOc) { [void]$u['project_configs'].Add((OcAnalyzeConfig $cfg $p 'project' $user)) }
                }
            }
        }
        $u['auth'] = OcAuthStores $user $d
        $u['data'] = OcScanData $user $d
        foreach ($c in $u['configs']) { $sp = G (G $c 'server') 'port'; if (Truthy $sp) { [void]$ports.Add($sp) } }
        $svcs = G $u['auth'] 'service'
        if (IsD $svcs) { foreach ($k in @($svcs.get_Keys())) { if (Truthy (G $svcs[$k] 'port')) { [void]$ports.Add($svcs[$k]['port']) } } }
        $u['present'] = (($u['configs'].Count -gt 0) -or ($u['project_configs'].Count -gt 0) -or [bool]$u['data']['exists'] -or ($null -ne (G $u['auth'] 'auth')) -or (IsDir $d['config']))
        [void]$out['users'].Add($u)
    }
    $out['env'] = OcEnv $userHomes
    $out['processes'] = OcProcesses
    $extra = (NewList)
    foreach ($p in $ports) { if (RxIs (PyS $p) '^[0-9]+$') { [void]$extra.Add([int](PyS $p)) } }
    $out['servers'] = OcServers $out['processes'] $extra
    $anyUser = $false
    foreach ($u in $out['users']) { if ($u['present']) { $anyUser = $true } }
    $anySrv = $false
    foreach ($s in $out['servers']) { if (Truthy (G $s 'confirmed_opencode')) { $anySrv = $true } }
    $managed = $out['managed']['configs']
    $out['present'] = (($out['installs'].Count -gt 0) -or ($out['processes'].Count -gt 0) -or $anyUser -or $anySrv -or ($managed.Count -gt 0))
    if (-not $out['present']) {
        # OpenCode yoksa gurultu uretme
        while ($script:FND.Count -gt $mark) { $script:FND.RemoveAt($script:FND.Count - 1) }
        return [ordered]@{ present = $false }
    }

    # --- kullanici duzeyi etkin durum (yonetilen konfig her seyi ezer) ---
    if ($managed.Count -eq 0) {
        $dl = (NewList)
        foreach ($x in $out['managed']['dirs']) { [void]$dl.Add([string]$x['path']) }
        AddF 'OC_NO_MANAGED_POLICY' ('yonetilen konfig bulunamadi: ' + ($dl -join ', ')) '' ([string]$out['managed']['dirs'][0]['path']) 'OpenCode politika'
    }
    $allowedProv = $script:OcOpts.allowed_providers
    $present = (NewList)
    foreach ($u in $out['users']) {
        if (-not $u['present']) { continue }
        [void]$present.Add($u)
        $chain = (NewList)   # dusukten yuksege oncelik
        foreach ($c in $u['configs']) { [void]$chain.Add($c) }
        foreach ($c in $managed) { [void]$chain.Add($c) }
        $shell = $null; $share = $null; $restr = $false; $anyV1 = $false
        foreach ($c in $chain) {
            if ($null -ne $c['posture']['shell_default']) { $shell = $c['posture']['shell_default'] }
            if (Truthy (G $c 'share')) { $share = $c['share'] }
            if (Truthy (G $c 'provider_restriction')) { $restr = $true }
            if ($c['format'] -eq 'v1') { $anyV1 = $true }
        }
        $shellEff = 'allow (varsayilan)'
        if (Truthy $shell) { $shellEff = $shell }
        $shareEff = 'manual (varsayilan)'
        if ($null -ne $share) { $shareEff = $share }
        $u['effective'] = [ordered]@{ shell_default = $shellEff; share = $shareEff; provider_restriction = $restr; managed_policy = ($managed.Count -gt 0) }
        $anchor = [string]$u['dirs']['config']
        if ($u['configs'].Count -gt 0) { $anchor = [string]$u['configs'][0]['path'] }
        if (-not (InList @('ask', 'deny') (PyS $shell))) {
            $sv = 'tanimsiz -> allow'
            if (Truthy $shell) { $sv = PyS $shell }
            AddF 'OC_PERMISSIVE_DEFAULTS' (PF "etkin shell izni: {0} (global+yonetilen konfigde 'ask'/'deny' varsayilani yok)" $sv) $u['user'] $anchor 'OpenCode izinler'
        }
        if (((-not (InList @('disabled', 'auto') (PyS $shareEff))) -and $anyV1) -or ($chain.Count -eq 0)) { AddF 'OC_SHARE_NOT_DISABLED' (PF 'etkin share ayari: {0}' $shareEff) $u['user'] $anchor 'OpenCode paylasim' }
        if (-not $restr) { AddF 'OC_PROVIDER_UNRESTRICTED' 'enabled_providers / provider.use politikasi yok' $u['user'] $anchor 'OpenCode saglayici' }
        $provs = (NewList)
        foreach ($x in (GLst $u['auth'] 'providers_authenticated')) { [void]$provs.Add([string]$x) }
        foreach ($c in (Concat $u['configs'] $u['project_configs'])) { foreach ($k in @($c['providers'].get_Keys())) { [void]$provs.Add([string]$k) } }
        $u['providers_in_use'] = UniqueSorted $provs
        if ($allowedProv.Count -gt 0) {
            $bad = (NewList)
            foreach ($p in $u['providers_in_use']) { if (-not (InList $allowedProv $p.ToLowerInvariant())) { [void]$bad.Add($p) } }
            if ($bad.Count -gt 0) { AddF 'OC_UNAPPROVED_PROVIDER' (PF 'onayli liste disi saglayici: {0} (onayli: {1})' ($bad -join ', ') ($allowedProv -join ', ')) $u['user'] $anchor 'OpenCode saglayici' }
        }
    }
    $vers = (NewList); $vuln = (NewList); $names = (NewList); $pdirs = (NewList); $pinuse = (NewList)
    $cg = 0; $cp2 = 0; $mcpN = 0; $plugN = 0; $sess = 0; $shared = 0
    foreach ($i in $out['installs']) {
        if (Truthy $i['version']) { [void]$vers.Add((PyS $i['version'])) }
        foreach ($v in $i['vulnerabilities']) { [void]$vuln.Add([string]$v['id']) }
    }
    foreach ($u in $present) {
        [void]$names.Add($u['user'])
        $cg += $u['configs'].Count; $cp2 += $u['project_configs'].Count
        foreach ($c in (Concat $u['configs'] $u['project_configs'])) { $mcpN += $c['mcp_servers'].Count; $plugN += $c['plugins'].Count }
        foreach ($e in $u['extensions']) { $plugN += $e['plugins'].Count }
        $sess += [int]$u['data']['sessions']; $shared += $u['data']['shared'].Count
        foreach ($x in $u['data']['session_dirs']) { [void]$pdirs.Add([string]$x) }
        foreach ($x in (GLst $u 'providers_in_use')) { [void]$pinuse.Add([string]$x) }
    }
    foreach ($c in $managed) { $mcpN += $c['mcp_servers'].Count }
    $srvOk = 0
    foreach ($s in $out['servers']) { if (Truthy (G $s 'confirmed_opencode')) { $srvOk++ } }
    $fcount = 0
    for ($i = $mark; $i -lt $script:FND.Count; $i++) { if ($script:FND[$i]['severity'] -ne 'info') { $fcount++ } }
    $out['summary'] = [ordered]@{ versions = (UniqueSorted $vers); vulnerable = (UniqueSorted $vuln); users_with_opencode = $names; configs_global = $cg; configs_project = $cp2; configs_managed = $managed.Count
        mcp_servers = $mcpN; plugins = $plugN; sessions = $sess; shared_sessions = $shared; project_dirs_touched = (Take (UniqueSorted $pdirs) 50); providers_in_use = (UniqueSorted $pinuse)
        servers_confirmed = $srvOk; processes = $out['processes'].Count; findings = $fcount }
    Log (PF '    opencode: surum={0} konfig={1}(global)+{2}(proje)+{3}(yonetilen) mcp={4} oturum={5} paylasilan={6} sunucu={7}' $out['summary']['versions'] $cg $cp2 $managed.Count $mcpN $sess $shared $srvOk)
    return $out
}

# =========================================================================== #
# Bolum 11: Skill butunlugu (dosya hash'leri, klasor ozeti, script taramasi, onayli liste)
# =========================================================================== #
function ReadFileBytes([string]$path, [int]$max) {
    # Dosyanin ilk $max baytini okur (baska bir proses yazmak icin acmis olsa da). Hata cagirana firlatilir.
    $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $len = [int][Math]::Min([int64]$fs.Length, [int64]$max)
        $buf = New-Object byte[] $len
        $n = 0
        while ($n -lt $len) { $r = $fs.Read($buf, $n, $len - $n); if ($r -le 0) { break }; $n += $r }
        return ,$buf
    } finally { $fs.Close() }
}
function SkillHashFile([string]$path) {
    # Tek dosya: ham bayttan tam SHA-256 + satir sonu/BOM'dan bagimsiz 'normalize' SHA-256 (metin dosyalarinda CRLF->LF, UTF-8 BOM atilir).
    # Normalize ozet, ayni skill'in Windows ve macOS kopyalarinin ayni onayli listeyle eslesebilmesi icindir.
    $rec = @{ bytes = $null; sha256 = $null; sha256_normalized = $null; is_text = $false; head = ''; text = $null; error = $null }
    try {
        $size = [int64]0
        $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try { $size = [int64]$fs.Length } finally { $fs.Close() }
        $rec.bytes = $size
        if ($size -le 5000000) {
            $data = ReadFileBytes $path 5000000
            $rec.sha256 = BytesSha256 $data
            $rec.head = [System.BitConverter]::ToString($data, 0, [Math]::Min(4, $data.Length))
            if ([Array]::IndexOf($data, [byte]0, 0, [Math]::Min($data.Length, 8192)) -lt 0) {
                $rec.is_text = $true
                $start = 0
                if (($data.Length -ge 3) -and ($data[0] -eq 239) -and ($data[1] -eq 187) -and ($data[2] -eq 191)) { $start = 3 }
                # Latin-1 bayt<->karakter birebir oldugu icin bayt duzeyinde CRLF->LF donusumu metin islemiyle yapilir
                $lat = [System.Text.Encoding]::GetEncoding(28591)
                $s = $lat.GetString($data, $start, $data.Length - $start)
                if (($start -eq 0) -and ($s.IndexOf("`r`n", [System.StringComparison]::Ordinal) -lt 0)) { $rec.sha256_normalized = $rec.sha256 }
                else { $rec.sha256_normalized = BytesSha256 ($lat.GetBytes($s.Replace("`r`n", "`n"))) }
                $rec.text = [System.Text.Encoding]::UTF8.GetString($data)
            } else { $rec.sha256_normalized = $rec.sha256 }
        } else {
            $hx = FileSha256 $path
            $rec.sha256 = $hx
            $rec.sha256_normalized = $hx
            $hb = ReadFileBytes $path 8
            $rec.head = [System.BitConverter]::ToString($hb, 0, [Math]::Min(4, $hb.Length))
        }
    } catch { $rec.error = [string]$_.Exception.GetType().Name }
    return $rec
}
function SkillFileType([string]$rel, $h) {
    $base = $rel.Substring($rel.LastIndexOf('/') + 1)
    $ext = ''
    $di = $base.LastIndexOf('.')
    if ($di -gt 0) { $ext = $base.Substring($di).ToLowerInvariant() }
    $head = [string]$h.head
    if ($base.ToLowerInvariant() -eq 'skill.md') { return 'skill_md' }
    if ((InList $SKILL_BINARY_EXTS $ext) -or (InList $SKILL_BINARY_MAGIC $head) -or $head.StartsWith('4D-5A')) { return 'binary' }
    if ((InList $SKILL_SCRIPT_EXTS $ext) -or ($h.is_text -and $head.StartsWith('23-21'))) { return 'script' }
    if (-not $h.is_text) { return 'data' }
    if (InList $SKILL_DOC_EXTS $ext) { return 'doc' }
    return 'other'
}
function SkillScanScript([string]$txt) {
    # OpenCode plugin taramasiyla ayni kaliplar; @(nedenler, dis adresler) dondurur
    $t = Cut $txt 1000000
    $u = (NewList)
    foreach ($m in (RxAll $t $RX['OC_PLUGIN_EXT_NET'])) { [void]$u.Add($m.Value) }
    $urls = Take (UniqueSorted $u) 10
    $sa = (NewList)
    foreach ($m in (RxAll $t $RX['OC_PLUGIN_SECRET_ACCESS'])) { [void]$sa.Add($m.Value) }
    $secretAccess = Take (UniqueSorted $sa) 10
    $reasons = (NewList)
    if (($urls.Count -gt 0) -and ($secretAccess.Count -gt 0)) { [void]$reasons.Add((PF 'dis ag ({0}) + hassas veri erisimi ({1})' (Cut $urls[0] 60) ((Take $secretAccess 3) -join ', '))) }
    $m = RxM $t $RX['SUSPICIOUS_CMD']
    if ($m.Success) { [void]$reasons.Add('indir-calistir/exfil kalibi: ' + (Cut $m.Value 60)) }
    $m = RxM $t $RX['OC_PLUGIN_OBF']
    if ($m.Success) { [void]$reasons.Add('dinamik kod/obfuscation: ' + (Cut $m.Value 40)) }
    return @($reasons, $urls)
}
function SkillNfc([string]$rel) {
    # Dosya adlari NFC'ye cevrilir: macOS (NFD) ve Windows (NFC) ayni Turkce dosya adini farkli baytlarla saklayabilir
    return $rel.Normalize([System.Text.NormalizationForm]::FormC)
}
function SkillDigest($pairs) {
    # Klasor ozeti: goreli yola (NFC, '/' ayracli) gore sirali 'yol<TAB>hash<LF>' satirlarinin SHA-256'si
    $map = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
    $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in $pairs) {
        $rel = SkillNfc ([string]$p[0])
        $sha = '?'
        if ($p[1]) { $sha = [string]$p[1] }
        if (-not $map.ContainsKey($rel)) { [void]$names.Add($rel) }
        $map[$rel] = $sha
    }
    $names.Sort([System.StringComparer]::Ordinal)
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in $names) { [void]$sb.Append($k + "`t" + $map[$k] + "`n") }
    return (BytesSha256 ([System.Text.Encoding]::UTF8.GetBytes($sb.ToString())))
}
function LoadApprovedSkills([string]$path) {
    # Onayli skill listesi. Iki bicim kabul edilir:
    #   - -ExportSkillsBaseline ile uretilen JSON ({"skills": [{"name", "digest", "digest_normalized", "files": {yol: hash}}]})
    #   - duz metin: satir basina '<64 hane sha256>  <skill adi>' (# ile baslayan satirlar yorum)
    if (-not $path) { return $null }
    $out = @{ path = $path; entries = 0; digests = (New-Object 'System.Collections.Generic.HashSet[string]'); by_name = @{}; error = $null }
    $txt = SafeRead $path 20000000
    if ($null -eq $txt) { $out.error = 'okunamadi'; return $out }
    $data = $null
    $lead = $txt.TrimStart()
    if ($lead.StartsWith('{') -or $lead.StartsWith('[')) { $data = ParseJson $txt }
    $entries = $null
    if (IsD $data) { $entries = G $data 'skills' } elseif (IsL $data) { $entries = $data }
    if (IsL $entries) {
        foreach ($e in $entries) {
            if (-not (IsD $e)) { continue }
            $ds = (NewList)
            foreach ($k in @('digest', 'digest_normalized')) { if (Truthy (G $e $k)) { [void]$ds.Add((PyS $e[$k]).ToLowerInvariant()) } }
            if ($ds.Count -eq 0) { continue }
            $out.entries = $out.entries + 1
            foreach ($d in $ds) { [void]$out.digests.Add([string]$d) }
            if (Truthy (G $e 'name')) {
                $nk = (PyS $e['name']).ToLowerInvariant()
                if (-not $out.by_name.ContainsKey($nk)) { $out.by_name[$nk] = (NewList) }
                [void]$out.by_name[$nk].Add($e)
            }
        }
    } else {
        foreach ($line in ($txt -split "\r?\n")) {
            if ($line.TrimStart().StartsWith('#')) { continue }
            $m = RxM $line '^\s*([0-9a-fA-F]{64})\s*\*?\s*(.*?)\s*$'
            if (-not $m.Success) { continue }
            $dg = $m.Groups[1].Value.ToLowerInvariant()
            $nm = $m.Groups[2].Value
            $out.entries = $out.entries + 1
            [void]$out.digests.Add($dg)
            if ($nm) {
                $nk = $nm.ToLowerInvariant()
                if (-not $out.by_name.ContainsKey($nk)) { $out.by_name[$nk] = (NewList) }
                [void]$out.by_name[$nk].Add([ordered]@{ name = $nm; digest = $dg })
            }
        }
    }
    return $out
}
function SkillRoots([string]$h) {
    # @(tur, kapsam, skill klasoru) listesi
    $bases = (NewList)
    [void]$bases.Add(@('claude-skill', 'global', (JP $h '.claude/skills')))
    [void]$bases.Add(@('codex-skill', 'global', (JP $h '.codex/skills')))
    [void]$bases.Add(@('agents-skill', 'global', (JP $h '.agents/skills')))
    $ocd = OcDirs $h
    $occ = [string]$ocd['config']
    [void]$bases.Add(@('opencode-skill', 'global', (JP $occ 'skill')))
    [void]$bases.Add(@('opencode-skill', 'global', (JP $occ 'skills')))
    if ($ScanProjects) {
        foreach ($node in (ProjTree $h)) {
            if (SamePath $node.dir $h) { continue }
            foreach ($t in @(@('claude-skill', '.claude/skills'), @('agents-skill', '.agents/skills'), @('codex-skill', '.codex/skills'), @('opencode-skill', '.opencode/skill'), @('opencode-skill', '.opencode/skills'))) {
                $bp = JP $node.dir $t[1]
                if (IsDir $bp) { [void]$bases.Add(@([string]$t[0], 'project', $bp)) }
            }
        }
    }
    $out = (NewList)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($b in $bases) {
        $base = [string]$b[2]
        if (-not (IsDir $base)) { continue }
        $names = (NewList)
        try { foreach ($e in [System.IO.Directory]::GetFileSystemEntries($base)) { [void]$names.Add((BaseName $e)) } } catch { continue }
        foreach ($d in (Take (SortedL $names) 500)) {
            $p = [System.IO.Path]::Combine($base, [string]$d)
            if ((IsDir $p) -and $seen.Add((PathKey (RealPath $p)))) { [void]$out.Add(@([string]$b[0], [string]$b[1], $p)) }
        }
    }
    # Claude Code plugin'lerinin icindeki skill'ler: SKILL.md iceren klasorler
    $pl = JP $h '.claude/plugins'
    if (IsDir $pl) {
        $n = 0
        $stack = New-Object System.Collections.Stack
        $stack.Push(@($pl, 0))
        while ($stack.Count -gt 0) {
            $it = $stack.Pop()
            $d = [string]$it[0]
            $dep = [int]$it[1]
            $hasSkill = $false
            try { foreach ($f in [System.IO.Directory]::GetFiles($d)) { if (([System.IO.Path]::GetFileName($f)).ToLowerInvariant() -eq 'skill.md') { $hasSkill = $true; break } } } catch { }
            if ($hasSkill -and ($n -lt 300) -and $seen.Add((PathKey (RealPath $d)))) { [void]$out.Add(@('claude-plugin-skill', 'global', $d)); $n++ }
            if ($dep -gt 8) { continue }
            try {
                foreach ($sd in [System.IO.Directory]::GetDirectories($d)) {
                    $nm = [System.IO.Path]::GetFileName($sd)
                    if ((InList $SKILL_IGNORE_DIRS $nm) -or ($nm -eq 'node_modules') -or (IsLinkDir $sd)) { continue }
                    $stack.Push(@($sd, ($dep + 1)))
                }
            } catch { }
        }
    }
    return ,$out
}
function AnalyzeSkill([string]$user, [string]$kind, [string]$scope, [string]$path, $approved) {
    $root = $path.TrimEnd('\', '/')
    $name = BaseName $root
    $comp = 'skill:' + $name
    $files = (NewList)
    $truncated = $false
    # os.walk ile ayni sira: once dizindeki dosyalar (ada gore), sonra alt dizinler (ada gore, derinlik oncelikli)
    $stack = New-Object System.Collections.Stack
    $stack.Push($root)
    while (($stack.Count -gt 0) -and (-not $truncated)) {
        $d = [string]$stack.Pop()
        $fnames = (NewList)
        try { foreach ($f in [System.IO.Directory]::GetFiles($d)) { [void]$fnames.Add([System.IO.Path]::GetFileName($f)) } } catch { }
        foreach ($fn in (SortedL $fnames)) {
            $skip = $false
            foreach ($ig in $SKILL_IGNORE_FILES) { if (([string]$fn).ToLowerInvariant() -eq ([string]$ig).ToLowerInvariant()) { $skip = $true } }
            if ($skip) { continue }
            if ($files.Count -ge $SKILL_MAX_FILES) { $truncated = $true; break }
            $fp = [System.IO.Path]::Combine($d, [string]$fn)
            if (-not [System.IO.File]::Exists($fp)) { continue }
            $rel = $fp.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
            $hrec = SkillHashFile $fp
            $ftype = SkillFileType $rel $hrec
            $frec = [ordered]@{ rel = $rel; bytes = $hrec.bytes; sha256 = $hrec.sha256; sha256_normalized = $hrec.sha256_normalized; type = $ftype }
            if ($hrec.error) { $frec['error'] = $hrec.error }
            if (($ftype -eq 'script') -and ($null -ne $hrec.text)) {
                $sc = SkillScanScript $hrec.text
                $reasons = $sc[0]
                $urls = $sc[1]
                if ($urls.Count -gt 0) { $frec['external_urls'] = $urls }
                if ($reasons.Count -gt 0) {
                    $frec['suspicious'] = $reasons
                    AddF 'SKILL_SCRIPT_SUSPICIOUS' (PF '{0}/{1}: {2}' $name $rel ($reasons -join '; ')) $user $fp $comp
                }
            }
            [void]$files.Add($frec)
        }
        if ($truncated) { break }
        $dnames = (NewList)
        try {
            foreach ($sd in [System.IO.Directory]::GetDirectories($d)) {
                $nm = [System.IO.Path]::GetFileName($sd)
                if ((InList $SKILL_IGNORE_DIRS $nm) -or (IsLinkDir $sd)) { continue }
                [void]$dnames.Add($nm)
            }
        } catch { }
        $sortedDirs = SortedL $dnames
        for ($i = $sortedDirs.Count - 1; $i -ge 0; $i--) { $stack.Push([System.IO.Path]::Combine($d, [string]$sortedDirs[$i])) }
    }
    # dosyalari goreli yola gore sirala
    $keys = New-Object string[] $files.Count
    $items = New-Object object[] $files.Count
    for ($i = 0; $i -lt $files.Count; $i++) { $keys[$i] = [string]$files[$i]['rel']; $items[$i] = $files[$i] }
    [Array]::Sort($keys, $items, [System.StringComparer]::Ordinal)
    $files = (NewList)
    foreach ($it in $items) { [void]$files.Add($it) }
    $pairsRaw = (NewList); $pairsNorm = (NewList); $code = (NewList)
    $total = [int64]0; $nScripts = 0; $nBin = 0; $nSus = 0
    $smd = $null
    foreach ($f in $files) {
        [void]$pairsRaw.Add(@($f['rel'], $f['sha256']))
        [void]$pairsNorm.Add(@($f['rel'], $f['sha256_normalized']))
        if ($null -ne $f['bytes']) { $total += [int64]$f['bytes'] }
        if ($f['type'] -eq 'script') { $nScripts++; [void]$code.Add([string]$f['rel']) }
        if ($f['type'] -eq 'binary') { $nBin++; [void]$code.Add([string]$f['rel']) }
        if (Truthy (G $f 'suspicious')) { $nSus++ }
        if (($null -eq $smd) -and ($f['type'] -eq 'skill_md') -and (-not ([string]$f['rel']).Contains('/'))) { $smd = $f }
    }
    $rec = [ordered]@{ user = $user; kind = $kind; scope = $scope; name = $name; path = $path; is_symlink = (IsLinkDir $root); has_skill_md = $false; declared_name = $null
        description = $null; file_count = $files.Count; bytes = $total; truncated = $truncated; digest = (SkillDigest $pairsRaw); digest_normalized = (SkillDigest $pairsNorm)
        scripts = $nScripts; binaries = $nBin; suspicious_files = $nSus; status = $null; skill_md = $null; file_list = $files }
    if ($null -ne $smd) {
        $sp = [System.IO.Path]::Combine($root, [string]$smd['rel'])
        $rec['has_skill_md'] = $true
        $rec['skill_md'] = OcRulesCheck $user $sp $comp
        $fm = RxM (SafeRead $sp 200000) '(?s)\A\uFEFF?---\s*\n(.*?)\n---\s*(\n|$)'
        if ($fm.Success) {
            $m = RxM $fm.Groups[1].Value '(?m)^name\s*:\s*["'']?(.+?)["'']?\s*$'
            if ($m.Success) { $rec['declared_name'] = Cut $m.Groups[1].Value 120 }
            $m = RxM $fm.Groups[1].Value '(?m)^description\s*:\s*["'']?(.+?)["'']?\s*$'
            if ($m.Success) { $rec['description'] = Cut $m.Groups[1].Value 300 }
        }
    }
    if ($code.Count -gt 0) { AddF 'SKILL_CODE_PRESENT' (PF '{0}: {1} script, {2} ikili dosya: {3}' $name $nScripts $nBin ((Take $code 6) -join ', ')) $user $path $comp }
    if (($null -ne $approved) -and (-not $approved.error)) {
        if ($approved.digests.Contains([string]$rec['digest']) -or $approved.digests.Contains([string]$rec['digest_normalized'])) { $rec['status'] = 'approved' }
        else {
            $cands = $null
            $nk = $name.ToLowerInvariant()
            $dk = ''
            if ($rec['declared_name']) { $dk = ([string]$rec['declared_name']).ToLowerInvariant() }
            if ($approved.by_name.ContainsKey($nk)) { $cands = $approved.by_name[$nk] }
            elseif ($dk -and $approved.by_name.ContainsKey($dk)) { $cands = $approved.by_name[$dk] }
            if (($null -ne $cands) -and ($cands.Count -gt 0)) {
                $rec['status'] = 'modified'
                $base = $cands[0]
                foreach ($c in $cands) { if (IsD (G $c 'files')) { $base = $c; break } }
                $rec['approved_digest'] = Or2 (G $base 'digest_normalized') (G $base 'digest')
                $detail = ''
                $bfRaw = G $base 'files'
                if (IsD $bfRaw) {
                    $bf = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
                    foreach ($k in @($bfRaw.get_Keys())) { $bf[(SkillNfc ([string]$k))] = (PyS $bfRaw[$k]).ToLowerInvariant() }
                    $cur = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
                    foreach ($f in $files) { $cur[(SkillNfc ([string]$f['rel']))] = $f }
                    $changed = (NewList); $added = (NewList); $removed = (NewList)
                    foreach ($r in @($cur.get_Keys())) {
                        if ($bf.ContainsKey($r)) {
                            $cf = $cur[$r]
                            if (($bf[$r] -ne [string]$cf['sha256']) -and ($bf[$r] -ne [string]$cf['sha256_normalized'])) { [void]$changed.Add($r) }
                        } else { [void]$added.Add($r) }
                    }
                    foreach ($r in @($bf.get_Keys())) { if (-not $cur.ContainsKey($r)) { [void]$removed.Add($r) } }
                    $changes = [ordered]@{ changed = (Take (SortedL $changed) 20); added = (Take (SortedL $added) 20); removed = (Take (SortedL $removed) 20) }
                    $rec['changes'] = $changes
                    $detail = PF ' degisen={0} eklenen={1} silinen={2}' (Take $changes['changed'] 5) (Take $changes['added'] 5) (Take $changes['removed'] 5)
                }
                AddF 'SKILL_MODIFIED' (PF '{0}: ozet={1} onayli={2}{3}' $name (Cut $rec['digest_normalized'] 12) (Cut (PyS $rec['approved_digest']) 12) $detail) $user $path $comp
            } else {
                $rec['status'] = 'unapproved'
                AddF 'SKILL_UNAPPROVED' (PF '{0} ({1}, {2}) ozet={3} dosya={4} script={5}' $name $kind $scope (Cut $rec['digest_normalized'] 12) $files.Count $nScripts) $user $path $comp
            }
        }
    }
    return $rec
}
function CollectSkills($userHomes, $approved) {
    $out = [ordered]@{ skills = (NewList); approved_list = $null; summary = [ordered]@{} }
    $checked = (($null -ne $approved) -and (-not $approved.error))
    if ($null -ne $approved) {
        $out['approved_list'] = [ordered]@{ path = $approved.path; entries = $approved.entries; error = $approved.error }
        # sessiz modda da yazilir: yanlis yol verilirse kontrol fark edilmeden devre disi kalmasin
        if ($approved.error -or ($approved.entries -eq 0)) { [Console]::Error.WriteLine('[!] UYARI: onayli skill listesi okunamadi ya da bos, karsilastirma yapilmadi: ' + [string]$approved.path) }
    }
    foreach ($uh in $userHomes) {
        foreach ($r in (SkillRoots ([string]$uh[1]))) { [void]$out['skills'].Add((AnalyzeSkill ([string]$uh[0]) ([string]$r[0]) ([string]$r[1]) ([string]$r[2]) $approved)) }
    }
    $nFiles = 0; $nCode = 0; $nSus = 0; $nA = 0; $nM = 0; $nU = 0
    foreach ($s in $out['skills']) {
        $nFiles += [int]$s['file_count']
        if (([int]$s['scripts'] -gt 0) -or ([int]$s['binaries'] -gt 0)) { $nCode++ }
        $nSus += [int]$s['suspicious_files']
        if ($s['status'] -eq 'approved') { $nA++ } elseif ($s['status'] -eq 'modified') { $nM++ } elseif ($s['status'] -eq 'unapproved') { $nU++ }
    }
    $vA = $null; $vM = $null; $vU = $null
    if ($checked) { $vA = $nA; $vM = $nM; $vU = $nU }
    $out['summary'] = [ordered]@{ skills_total = $out['skills'].Count; files_total = $nFiles; with_code = $nCode; suspicious_files = $nSus; approved = $vA; modified = $vM; unapproved = $vU }
    Log (PF '    skills: {0} skill, {1} dosya, kodlu={2} supheli dosya={3} onayli={4} degismis={5} onaysiz={6}' $out['skills'].Count $nFiles $nCode $nSus $vA $vM $vU)
    return $out
}
function ExportSkillsBaseline($report, [string]$path) {
    # Bu makinedeki skill'lerden onayli liste (baseline) uretir; -ApprovedSkills ile diger cihazlarda kullanilir
    $list = (NewList)
    foreach ($s in (GLst (G $report['sections'] 'skills') 'skills')) {
        $fm = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($f in $s['file_list']) { $fm[(SkillNfc ([string]$f['rel']))] = $f['sha256_normalized'] }
        [void]$list.Add([ordered]@{ name = $s['name']; kind = $s['kind']; digest = $s['digest']; digest_normalized = $s['digest_normalized']; files = $fm })
    }
    $data = [ordered]@{ schema = 'skills-baseline/1'; generated_at = $report['generated_at']; host = $report['host']['hostname']; skills = $list }
    WriteText $path (ToJson $data)
}

# =========================================================================== #
# Ana akis, skor, ciktilar
# =========================================================================== #
function PostureScore($findings) {
    $score = 100.0
    $bySev = [ordered]@{}
    $seen = @{}
    foreach ($f in $findings) {
        $sv = [string]$f['severity']
        if ($bySev.Contains($sv)) { $bySev[$sv] = [int]$bySev[$sv] + 1 } else { $bySev[$sv] = 1 }
        # ayni id tekrarlarinda azalan agirlik
        $n = 0
        if ($seen.ContainsKey([string]$f['id'])) { $n = [int]$seen[[string]$f['id']] }
        $seen[[string]$f['id']] = $n + 1
        $score -= ([double]$SEV_WEIGHT[$sv]) / (1 + $n * 0.5)
    }
    $s = [int][Math]::Max(0, [Math]::Round($score, [System.MidpointRounding]::ToEven))
    $grade = 'F'
    if ($s -ge 90) { $grade = 'A' } elseif ($s -ge 75) { $grade = 'B' } elseif ($s -ge 55) { $grade = 'C' } elseif ($s -ge 35) { $grade = 'D' }
    return [ordered]@{ score = $s; grade = $grade; by_severity = $bySev }
}
function CountOf($sec, [string]$name, [string]$key) {
    $v = G (G $sec $name) $key
    if (IsL $v) { return (AsL $v).Count }
    return 0
}
function BugLikeErrors([int]$from) {
    # $Error icinden betik hatasi gibi gorunenler (dosya bulunamadi / erisim reddi gibi beklenen hatalar sayilmaz)
    $o = (NewList)
    $rxBug = 'InvokeMethodOnNull|MethodNotFound|PropertyNotFound|PropertyAssignment|CommandNotFound|NullArray|InvalidCast|MethodCountCouldNotFindBest|ParameterBinding|ArgumentTransformation|CannotIndex|BadOperatorArgument|ParameterArgumentValidation|MethodArgumentConversion|PositionalParameterNotFound|NamedParameterNotFound|OperatorRequires|ArrayAssignmentFailed|MethodArgumentCount|CannotConvert|BadExpression|TypeNotFound|FormatError|FormatException|IndexOutOfRange|ArgumentOutOfRange|ArgumentNull|ArgumentException|NullReference|InvalidOperationException|KeyNotFound|NotSupportedException'
    $n = $global:Error.Count - $from
    for ($i = 0; $i -lt $n; $i++) {
        $e = $global:Error[$i]
        if ($e -isnot [System.Management.Automation.ErrorRecord]) { continue }
        $fq = [string]$e.FullyQualifiedErrorId
        if (-not (RxIs $fq $rxBug)) { continue }
        $ln = 0; $src = ''
        if ($null -ne $e.InvocationInfo) { $ln = [int]$e.InvocationInfo.ScriptLineNumber; $src = ([string]$e.InvocationInfo.Line).Trim() }
        [void]$o.Add(('satir {0} [{1}] {2} :: {3}' -f $ln, $fq, (Cut (RedactText ([string]$e.Exception.Message)) 200), (Cut $src 200)))
    }
    $o.Reverse()
    return ,$o
}
function NullIfEmpty($s) { if ($s) { return [string]$s } return $null }

function RunInventory {
    $all = @('tools', 'browser', 'agents', 'rules', 'persistence', 'skills', 'credentials', 'runtimes', 'os', 'data', 'mcp', 'opencode')
    $secs = (NewList)
    if ($Sections) { foreach ($x in $Sections.Split(',')) { if ($x.Trim()) { [void]$secs.Add($x.Trim()) } } } else { foreach ($x in $all) { [void]$secs.Add($x) } }
    if ($OpencodeOnly) { $secs = (NewList); [void]$secs.Add('opencode') }
    $userHomes = DiscoverHomes
    $corp = (NewList)
    foreach ($c in $CorpDomains.Split(',')) { if ($c.Trim()) { [void]$corp.Add($c.Trim().ToLowerInvariant()) } }
    $allowHosts = (NewList)
    foreach ($a in $AllowedEndpoints.Split(',')) { if ($a.Trim()) { [void]$allowHosts.Add($a.Trim()) } }
    $approved = $null
    if ($ApprovedTools -and (IsFile $ApprovedTools)) {
        $approved = (NewList)
        foreach ($l in (([string](SafeRead $ApprovedTools)) -split "\r?\n")) { if ($l.Trim() -and (-not $l.StartsWith('#'))) { [void]$approved.Add($l.Trim().ToLowerInvariant()) } }
    }
    $hostName = [string][System.Net.Dns]::GetHostName()
    if (-not $hostName) { $hostName = [string]$env:COMPUTERNAME }
    $fqdn = $hostName
    try { $fqdn = [string][System.Net.Dns]::GetHostEntry($hostName).HostName } catch { }
    $ips = (NewList)
    try { foreach ($ip in [System.Net.Dns]::GetHostAddresses($hostName)) { [void]$ips.Add([string]$ip.IPAddressToString) } } catch { }
    $arch = [string]$env:PROCESSOR_ARCHITECTURE
    if (-not $arch) { $arch = (RunCmd 'uname' @('-m') 5).Trim() }
    $users = (NewList)
    foreach ($uh in $userHomes) { [void]$users.Add([string]$uh[0]) }

    $report = [ordered]@{
        tool = 'ai_endpoint_inventory'; version = $script:VERSION; schema_version = $script:SCHEMA
        generated_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.ffffffzzz')
        host = [ordered]@{ hostname = $hostName; fqdn = $fqdn; os = (OsPlatform); arch = $arch; user = $script:Me; users_scanned = $users; python = $null
            powershell = ([string]$PSVersionTable.PSVersion + ' (' + [string]$PSVersionTable.PSEdition + ')'); ips = (UniqueSorted $ips) }
        options = [ordered]@{ out_dir = $OutDir; sections = (NullIfEmpty $Sections); all_users = [bool]$AllUsers; scan_projects = [bool]$ScanProjects; depth = $Depth; probe = [bool]$Probe
            enumerate = [bool]$Enumerate; enumerate_filter = (NullIfEmpty $EnumerateFilter); timeout = $Timeout; pii_scan = [bool]$PiiScan; pii_max_mb = $PiiMaxMb
            no_models_scan = [bool]$NoModelsScan; corp_domains = (NullIfEmpty $CorpDomains); allowed_endpoints = (NullIfEmpty $AllowedEndpoints); approved_tools = (NullIfEmpty $ApprovedTools)
            opencode_only = [bool]$OpencodeOnly; oc_system_dir = (NullIfEmpty $OcSystemDir); approved_skills = (NullIfEmpty $ApprovedSkills)
            export_skills_baseline = (NullIfEmpty $ExportSkillsBaseline); oc_allowed_providers = (NullIfEmpty $OcAllowedProviders); cef = [bool]$Cef
            post_url = (NullIfEmpty $PostUrl); no_files = [bool]$NoFiles; json_stdout = [bool]$JsonStdout; quiet = [bool]$Quiet }
        sections = [ordered]@{}; findings = (NewList); summary = [ordered]@{}
    }
    Log (PF '[*] Host: {0}  kullanicilar: {1}  bolumler: {2}' $hostName ($users -join ', ') ((SortedL $secs) -join ','))
    $sec = $report['sections']
    try { $global:MaximumErrorCount = 8192 } catch { }
    $global:Error.Clear()
    $errMark = 0

    if (InList $secs 'tools') { Log '[*] tools...'; $sec['tools'] = CollectTools $userHomes $approved }
    if (InList $secs 'browser') { Log '[*] browser...'; $sec['browser'] = CollectBrowser $userHomes }
    if (InList $secs 'agents') { Log '[*] agents...'; $sec['agents'] = CollectAgents $userHomes $corp $allowHosts }
    if (InList $secs 'rules') { Log '[*] rules...'; $sec['rules'] = CollectRules $userHomes }
    if (InList $secs 'persistence') { Log '[*] persistence...'; $sec['persistence'] = CollectPersistence $userHomes }
    if (InList $secs 'skills') { Log '[*] skills...'; $sec['skills'] = CollectSkills $userHomes (LoadApprovedSkills $ApprovedSkills) }
    if (InList $secs 'credentials') { Log '[*] credentials...'; $sec['credentials'] = CollectCredentials $userHomes }
    if (InList $secs 'runtimes') { Log '[*] runtimes...'; $sec['runtimes'] = CollectRuntimes $userHomes }
    if (InList $secs 'os') { Log '[*] os...'; $sec['os'] = CollectOs }
    if (InList $secs 'data') { Log '[*] data...'; $sec['data'] = CollectData $userHomes }
    $mcpIndex = @{}
    if (InList $secs 'mcp') {
        Log '[*] mcp...'
        $mcpRep = RunMcp $userHomes
        if (IsD $mcpRep) {
            $sec['mcp'] = $mcpRep
            foreach ($s in $mcpRep['servers']) { AddMcpF $s; $mcpIndex[(PathKey ([string]$s['source_file'])) + '|' + [string]$s['name']] = $s }
            Log (PF '    mcp: {0} sunucu, risk={1}' $mcpRep['summary']['servers_total'] $mcpRep['summary']['servers_by_risk'])
        } else { $sec['mcp'] = [ordered]@{ error = 'mcp bolumu calistirilamadi' } }
    }
    if (InList $secs 'opencode') {
        Log '[*] opencode...'
        $ap = (NewList)
        foreach ($x in $OcAllowedProviders.Split(',')) { if ($x.Trim()) { [void]$ap.Add($x.Trim().ToLowerInvariant()) } }
        # MCP bolumu calistiysa yetenek envanteri oradan alinir; sunucular ikinci kez baslatilmaz
        $script:OcOpts = @{ corp = $corp; allow_hosts = $allowHosts; allowed_providers = $ap; enumerate = ([bool]$Enumerate -and (-not (InList $secs 'mcp'))); mcp_index = $mcpIndex }
        $sec['opencode'] = CollectOpencode $userHomes
    }
    foreach ($name in @($sec.get_Keys())) { if ($null -eq $sec[$name]) { $sec[$name] = [ordered]@{ error = 'bolum sonuc uretmedi (betik hatasi; _errors.log dosyasina bakin)' } } }

    # Ayni kanitin farkli bolumlerden iki kez raporlanmasini engelle
    $uniq = (NewList)
    $seenF = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($f in $script:FND) {
        $u = [string](G $f 'user')
        if (([string]$f['id']).StartsWith('MCP_')) { $u = '' }
        if ($seenF.Add(([string]$f['id'] + "`n" + $u + "`n" + [string](G $f 'path') + "`n" + [string](G $f 'evidence')))) { [void]$uniq.Add($f) }
    }
    # kararli siralama: once onem derecesi (azalan), sonra id; esitlerde ekleme sirasi korunur
    $keys = New-Object string[] $uniq.Count
    $items = New-Object object[] $uniq.Count
    for ($i = 0; $i -lt $uniq.Count; $i++) {
        $keys[$i] = ('{0} {1} {2:D8}' -f (9 - [int]$SEV_ORDER[[string]$uniq[$i]['severity']]), [string]$uniq[$i]['id'], $i)
        $items[$i] = $uniq[$i]
    }
    [Array]::Sort($keys, $items, [System.StringComparer]::Ordinal)
    $sorted = (NewList)
    foreach ($it in $items) { [void]$sorted.Add($it) }
    # son guvenlik agi: secret / TCKN / IBAN / kart no hicbir alanda acik kalmaz
    $findings = RedactReport $sorted
    $report['findings'] = $findings
    $report['sections'] = RedactReport $sec
    $sec = $report['sections']
    $ps = PostureScore $findings
    $comp = [ordered]@{}
    $top = (NewList)
    foreach ($f in $findings) {
        $asi = [string]$f['owasp_agentic']
        if (-not $comp.Contains($asi)) { $comp[$asi] = 0 }
        if ($f['severity'] -ne 'info') { $comp[$asi] = [int]$comp[$asi] + 1 }
        if ((InList @('critical', 'high') $f['severity']) -and ($top.Count -lt 15)) { [void]$top.Add([ordered]@{ id = $f['id']; severity = $f['severity']; component = $f['component']; evidence = (Cut $f['evidence'] 120) }) }
    }
    $mcpTotal = G (G (G $sec 'mcp') 'summary') 'servers_total'
    if ($null -eq $mcpTotal) { $mcpTotal = 0 }
    $ocSum = $null
    if (Truthy (G (G $sec 'opencode') 'present')) { $ocSum = G (G $sec 'opencode') 'summary' }
    $skSum = G (G $sec 'skills') 'summary'
    if (-not (Truthy $skSum)) { $skSum = $null }
    $report['summary'] = [ordered]@{
        posture_score = $ps['score']; grade = $ps['grade']; findings_by_severity = $ps['by_severity']; findings_total = $findings.Count
        findings_by_owasp_agentic = $comp; top_findings = $top
        ai_tools_installed = ((CountOf $sec 'tools' 'cli') + (CountOf $sec 'tools' 'desktop_apps') + (CountOf $sec 'tools' 'ide_extensions'))
        browser_ai_extensions = ((CountOf $sec 'browser' 'extensions') + (CountOf $sec 'browser' 'firefox_addons'))
        agents_configured = (CountOf $sec 'agents' 'agents'); mcp_servers = $mcpTotal; local_runtimes = (CountOf $sec 'runtimes' 'runtimes')
        transcript_locations = (CountOf $sec 'data' 'locations'); pii_counts = (G (G (G $sec 'data') 'pii') 'counts'); opencode = $ocSum; skills = $skSum
        duration_sec = [Math]::Round(((Get-Date) - $script:T0).TotalSeconds, 1)
    }
    $bugs = BugLikeErrors $errMark
    if ($bugs.Count -gt 0) { $report['diagnostics'] = [ordered]@{ script_errors = $bugs.Count } }
    return @($report, $bugs)
}

# ---- Ciktilar ----
function WriteText([string]$path, [string]$text, [bool]$bom = $false) {
    [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($bom)))
}
function CsvField($v) {
    if ($null -eq $v) { return '' }
    $s = PyS $v
    if ($s.IndexOfAny([char[]]@(';', '"', "`r", "`n")) -ge 0) { return '"' + $s.Replace('"', '""') + '"' }
    return $s
}
function CsvRow($sb, $fields) {
    $o = New-Object System.Collections.ArrayList
    foreach ($x in $fields) { [void]$o.Add((CsvField $x)) }
    [void]$sb.Append(($o -join ';') + "`r`n")
}
function Sub($d, $keys) {
    $o = [ordered]@{}
    if (IsD $d) { foreach ($k in @($d.get_Keys())) { if (InList $keys $k) { $o[[string]$k] = $d[$k] } } }
    return $o
}
function Without($d, $keys) {
    $o = [ordered]@{}
    if (IsD $d) { foreach ($k in @($d.get_Keys())) { if (-not (InList $keys $k)) { $o[[string]$k] = $d[$k] } } }
    return $o
}
function WriteOutputs($report) {
    [void][System.IO.Directory]::CreateDirectory($OutDir)
    $hn = [string]$report['host']['hostname']
    $base = [System.IO.Path]::Combine($OutDir, ('ai_inventory_{0}_{1}' -f ((Rx '[^A-Za-z0-9_\-.]').Replace($hn, '_')), (Get-Date).ToString('yyyyMMdd_HHmmss')))
    $paths = (NewList)
    WriteText ($base + '.json') (ToJson $report)
    [void]$paths.Add($base + '.json')

    $cols = @('hostname', 'generated_at', 'severity', 'id', 'title', 'component', 'user', 'path', 'evidence', 'owasp_agentic', 'owasp_llm', 'mitre_atlas', 'remediation')
    $sb = New-Object System.Text.StringBuilder
    CsvRow $sb $cols
    $nd = New-Object System.Text.StringBuilder
    foreach ($fd in $report['findings']) {
        $row = New-Object System.Collections.ArrayList
        [void]$row.Add($hn); [void]$row.Add($report['generated_at'])
        for ($i = 2; $i -lt $cols.Count; $i++) { if (Has $fd $cols[$i]) { [void]$row.Add($fd[$cols[$i]]) } else { [void]$row.Add('') } }
        CsvRow $sb $row
        $o = [ordered]@{ hostname = $hn; timestamp = $report['generated_at']; schema = $script:SCHEMA }
        foreach ($k in @($fd.get_Keys())) { $o[[string]$k] = $fd[$k] }
        [void]$nd.Append((ToJsonLine $o) + "`n")
    }
    WriteText ($base + '_findings.csv') $sb.ToString() $true
    [void]$paths.Add($base + '_findings.csv')
    WriteText ($base + '_findings.ndjson') $nd.ToString()
    [void]$paths.Add($base + '_findings.ndjson')

    # Envanter (bilesenler)
    $sb = New-Object System.Text.StringBuilder
    CsvRow $sb @('hostname', 'category', 'name', 'version', 'user', 'path', 'detail')
    $sec = $report['sections']
    $t = G $sec 'tools'
    foreach ($c in (GLst $t 'cli')) { CsvRow $sb @($hn, 'cli', $c['name'], (G $c 'version'), '', $c['path'], $c['binary']) }
    foreach ($a in (GLst $t 'desktop_apps')) { CsvRow $sb @($hn, 'desktop-app', $a['name'], (G $a 'version'), '', $a['path'], '') }
    foreach ($e in (GLst $t 'ide_extensions')) { CsvRow $sb @($hn, 'ide-extension', $e['id'], (G $e 'version'), $e['user'], $e['path'], $e['ide']) }
    foreach ($p in (GLst $t 'npm_global')) { CsvRow $sb @($hn, 'npm-global', $p['package'], (G $p 'version'), '', '', '') }
    foreach ($p in (GLst $t 'pip')) { CsvRow $sb @($hn, 'pip', $p['package'], (G $p 'version'), '', (G $p 'python'), '') }
    foreach ($e in (GLst (G $sec 'browser') 'extensions')) {
        CsvRow $sb @($hn, 'browser-extension', $e['name'], (G $e 'version'), $e['user'], $e['path'], (PF '{0} all_urls={1} high={2}' $e['browser'] $e['all_urls'] ((AsL $e['high_permissions']) -join ',')))
    }
    foreach ($a in (GLst (G $sec 'agents') 'agents')) {
        $pth = G $a 'settings_path'
        if (-not (Truthy $pth)) { $pth = G $a 'path' }
        if (-not (Truthy $pth)) { $pth = G (G $a 'global') 'path' }
        if (-not (Truthy $pth)) { $pth = '' }
        CsvRow $sb @($hn, 'agent-config', (G $a 'agent'), '', (G $a 'user'), $pth, (Cut (PyJson (Without $a @('agent', 'user'))) 400))
    }
    foreach ($r in (GLst (G $sec 'runtimes') 'runtimes')) {
        $pth = G $r 'path'
        if (-not (Truthy $pth)) { $pth = G $r 'binary' }
        if (-not (Truthy $pth)) { $pth = '' }
        $ru = ''
        if (Has $r 'user') { $ru = $r['user'] }
        CsvRow $sb @($hn, 'local-runtime', (G $r 'name'), (G $r 'version'), $ru, $pth, (Cut (PyJson (Sub $r @('models', 'env', 'ports', 'image', 'model_stats'))) 400))
    }
    foreach ($s in (GLst (G $sec 'mcp') 'servers')) {
        $tg = G $s 'url'
        if (-not (Truthy $tg)) { $tg = G $s 'command' }
        CsvRow $sb @($hn, 'mcp-server', $s['name'], '', (G $s 'user'), $s['source_file'], (PF '{0} {1} risk={2}' $s['client'] $tg $s['assessment']['level']))
    }
    $ocs = G $sec 'opencode'
    foreach ($i in (GLst $ocs 'installs')) {
        $vl = (NewList)
        foreach ($v in (GLst $i 'vulnerabilities')) { [void]$vl.Add([string]$v['id']) }
        CsvRow $sb @($hn, 'opencode-install', 'OpenCode', (G $i 'version'), (G $i 'user'), (G $i 'realpath'), (PF 'kurulum={0} zafiyet={1}' (G $i 'method') ($vl -join ',')))
    }
    foreach ($u in (GLst $ocs 'users')) {
        foreach ($c in (Concat (GLst $u 'configs') (GLst $u 'project_configs'))) {
            $nMcp = (AsL $c['mcp_servers']).Count
            $nPlug = (AsL $c['plugins']).Count
            CsvRow $sb @($hn, 'opencode-config', $c['scope'], $c['format'], $u['user'], $c['path'], (PF 'model={0} share={1} shell={2} mcp={3} plugin={4} saglayici={5}' (G $c 'model') (G $c 'share') $c['posture']['shell_default'] $nMcp $nPlug ((KeysOf $c['providers']) -join ',')))
            foreach ($pl in (GLst $c 'plugins')) { CsvRow $sb @($hn, 'opencode-plugin', $pl['spec'], '', $u['user'], $c['path'], (PF 'yerel={0} surum_sabit={1}' $pl['local'] $pl['pinned'])) }
            foreach ($ms in (GLst $c 'mcp_servers')) {
                $tl = (NewList)
                foreach ($x in (Take (AsL $ms['tools']) 10)) { [void]$tl.Add((PyS $x)) }
                CsvRow $sb @($hn, 'opencode-mcp', $ms['name'], '', $u['user'], $c['path'], (PF '{0} {1} risk={2} devre_disi={3} araclar={4}' $ms['transport'] (Cut $ms['target'] 120) $ms['risk'] $ms['disabled'] ($tl -join ',')))
            }
        }
        foreach ($e in (GLst $u 'extensions')) {
            foreach ($kind in @('plugins', 'tools', 'agents', 'commands', 'skills')) {
                foreach ($it in (GLst $e $kind)) {
                    $nm = G $it 'name'
                    if (-not (Truthy $nm)) { $nm = BaseName ([string]$it['path']) }
                    $sus = ''
                    if (Truthy (G $it 'suspicious')) { $sus = 'SUPHELI: ' + ((AsL $it['suspicious']) -join '; ') }
                    CsvRow $sb @($hn, ('opencode-' + $kind.Substring(0, $kind.Length - 1)), $nm, '', $u['user'], $it['path'], (PF 'kapsam={0} {1}' $e['scope'] $sus))
                }
            }
        }
        $a = G (G $u 'auth') 'auth'
        if (Truthy $a) { CsvRow $sb @($hn, 'opencode-auth', 'auth.json', '', $u['user'], $a['path'], (PF 'mode={0} saglayicilar={1}' (G $a 'mode') (G $a 'providers'))) }
        $dd = G $u 'data'
        if (Truthy (G $dd 'exists')) {
            $nShared = (AsL $dd['shared']).Count
            CsvRow $sb @($hn, 'opencode-data', 'oturum verisi', '', $u['user'], $dd['path'], (PF 'oturum={0} paylasilan={1} son={2} pii={3}' $dd['sessions'] $nShared (G $dd 'last_activity') (G (G $dd 'pii') 'counts')))
            foreach ($pd in (GLst $dd 'session_dirs')) {
                $bn = BaseName ([string]$pd)
                if (-not $bn) { $bn = [string]$pd }
                CsvRow $sb @($hn, 'opencode-project-dir', $bn, '', $u['user'], $pd, 'OpenCode ile calisilan proje dizini')
            }
        }
    }
    foreach ($c in (GLst (G $ocs 'managed') 'configs')) { CsvRow $sb @($hn, 'opencode-config', 'managed', $c['format'], $c['user'], $c['path'], (PF 'share={0} shell={1}' (G $c 'share') $c['posture']['shell_default'])) }
    foreach ($sv in (GLst $ocs 'servers')) {
        CsvRow $sb @($hn, 'opencode-server', (PF 'port {0}' $sv['port']), (G (G $sv 'probe') 'version'), '', (PF '{0}:{1}' $sv['addr'] $sv['port']), (PF 'pid={0} dogrulandi={1} parola_gerekli={2}' (G $sv 'pid') (G $sv 'confirmed_opencode') (G (G $sv 'probe') 'auth_required')))
    }
    foreach ($s in (GLst (G $sec 'skills') 'skills')) {
        $st = '-'
        if (Truthy $s['status']) { $st = [string]$s['status'] }
        CsvRow $sb @($hn, 'skill', $s['name'], '', $s['user'], $s['path'], (PF 'tur={0} kapsam={1} dosya={2} boyut={3} script={4} ikili={5} supheli={6} durum={7} ozet={8} ozet_norm={9}' $s['kind'] $s['scope'] $s['file_count'] (Human $s['bytes']) $s['scripts'] $s['binaries'] $s['suspicious_files'] $st $s['digest'] $s['digest_normalized']))
        foreach ($fl in $s['file_list']) {
            $sus = ''
            if (Truthy (G $fl 'suspicious')) { $sus = ' SUPHELI: ' + ((AsL $fl['suspicious']) -join '; ') }
            CsvRow $sb @($hn, 'skill-file', ([string]$s['name'] + '/' + [string]$fl['rel']), '', $s['user'], (JP ([string]$s['path']) ([string]$fl['rel'])), (PF 'tur={0} boyut={1} sha256={2}{3}' $fl['type'] $fl['bytes'] $fl['sha256'] $sus))
        }
    }
    foreach ($d in (GLst (G $sec 'data') 'locations')) {
        CsvRow $sb @($hn, 'ai-data', $d['name'], '', $d['user'], $d['path'], (PF '{0} dosya {1} son={2} pii={3}' $d['files'] $d['size'] $d['newest'] (G $d 'pii')))
    }
    WriteText ($base + '_inventory.csv') $sb.ToString() $true
    [void]$paths.Add($base + '_inventory.csv')

    if ($Cef) {
        $sevmap = @{ critical = 10; high = 8; medium = 5; low = 3; info = 1 }
        $sb = New-Object System.Text.StringBuilder
        $esc = { param($s) (PyS $s).Replace('\', '\\').Replace('=', '\=').Replace("`n", ' ') }
        foreach ($fd in $report['findings']) {
            [void]$sb.Append(('CEF:0|KKB|ai_endpoint_inventory|{0}|{1}|{2}|{3}|dvchost={4} suser={5} fname={6} msg={7} cs1Label=owasp_agentic cs1={8} cs2Label=mitre_atlas cs2={9} cs3Label=component cs3={10}' -f
                    $script:VERSION, $fd['id'], (& $esc $fd['title']), $sevmap[[string]$fd['severity']], $hn, (& $esc $fd['user']), (& $esc $fd['path']), (& $esc (Cut $fd['evidence'] 400)),
                    $fd['owasp_agentic'], $fd['mitre_atlas'], (& $esc $fd['component'])) + "`n")
        }
        WriteText ($base + '.cef') $sb.ToString()
        [void]$paths.Add($base + '.cef')
    }
    return @($base, $paths)
}
function Pad([string]$s, [int]$w) { return $s.PadRight($w) }
function PrintSummary($report) {
    $s = $report['summary']
    $w = [Console]::Out
    $w.WriteLine('')
    $w.WriteLine((PF '=== AI Endpoint Envanteri: {0} ({1}) ===' $report['host']['hostname'] ((AsL $report['host']['users_scanned']) -join ', ')))
    $w.WriteLine((PF ' Posture skoru      : {0} / 100  (not: {1})' $s['posture_score'] $s['grade']))
    $w.WriteLine((PF ' Bulgular           : {0}  (toplam {1})' $s['findings_by_severity'] $s['findings_total']))
    $nz = [ordered]@{}
    foreach ($k in @($s['findings_by_owasp_agentic'].get_Keys())) { if ([int]$s['findings_by_owasp_agentic'][$k] -gt 0) { $nz[$k] = $s['findings_by_owasp_agentic'][$k] } }
    $w.WriteLine((PF ' OWASP Agentic dagil: {0}' $nz))
    $w.WriteLine((PF ' AI araclari        : {0}   tarayici AI eklentisi: {1}   agent konfig: {2}   MCP sunucu: {3}   lokal runtime: {4}' $s['ai_tools_installed'] $s['browser_ai_extensions'] $s['agents_configured'] $s['mcp_servers'] $s['local_runtimes']))
    $w.WriteLine((PF ' Transkript konumu  : {0}   PII: {1}' $s['transcript_locations'] $s['pii_counts']))
    $sk = $s['skills']
    if (IsD $sk) {
        $w.WriteLine((PF " Skill'ler          : {0} skill, {1} dosya   kod iceren: {2}   supheli dosya: {3}   onayli/degismis/onaysiz: {4}/{5}/{6}" $sk['skills_total'] $sk['files_total'] $sk['with_code'] $sk['suspicious_files'] $sk['approved'] $sk['modified'] $sk['unapproved']))
    }
    $oc = $s['opencode']
    if (IsD $oc) {
        $vs = ((AsL $oc['versions']) -join ','); if (-not $vs) { $vs = '?' }
        $vu = ((AsL $oc['vulnerable']) -join ','); if (-not $vu) { $vu = '-' }
        $pv = ((AsL $oc['providers_in_use']) -join ','); if (-not $pv) { $pv = '-' }
        $w.WriteLine((PF ' OpenCode           : surum={0} zafiyet={1} kullanici={2} konfig={3}+{4}(proje)+{5}(yonetilen) mcp={6} plugin={7}' $vs $vu ((AsL $oc['users_with_opencode']) -join ',') $oc['configs_global'] $oc['configs_project'] $oc['configs_managed'] $oc['mcp_servers'] $oc['plugins']))
        $w.WriteLine((PF '                      oturum={0} paylasilan={1} sunucu={2} proses={3} saglayici={4} bulgu={5}' $oc['sessions'] $oc['shared_sessions'] $oc['servers_confirmed'] $oc['processes'] $pv $oc['findings']))
    }
    $w.WriteLine('')
    $shown = 0; $nonInfo = 0
    foreach ($f in $report['findings']) { if ($f['severity'] -ne 'info') { $nonInfo++ } }
    foreach ($f in $report['findings']) {
        if (-not (InList @('critical', 'high', 'medium') $f['severity'])) { continue }
        $w.WriteLine((' [{0}] {1} {2} {3}' -f (Pad ([string]$f['severity']).ToUpperInvariant() 8), (Pad (Cut $f['id'] 28) 28), (Pad (Cut $f['component'] 24) 24), (Cut $f['evidence'] 90)))
        if ($f['path']) { $w.WriteLine(('            ' + (Cut $f['path'] 110))) }
        $shown++
        if ($shown -ge 60) { $w.WriteLine((" ... ({0} bulgu daha; JSON/CSV'ye bakin)" -f ($nonInfo - $shown))); break }
    }
    $infos = (NewList); $cnt = 0
    foreach ($f in $report['findings']) { if (InList @('info', 'low') $f['severity']) { $cnt++; [void]$infos.Add([string]$f['id']) } }
    if ($cnt -gt 0) { $w.WriteLine(''); $w.WriteLine((' Bilgi/dusuk ({0}): {1}' -f $cnt, ((UniqueSorted $infos) -join ', '))) }
}

# ---- Giris noktasi ----
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    [Console]::Error.WriteLine('[!] PowerShell dil modu: ' + [string]$ExecutionContext.SessionState.LanguageMode + '. Bu betik FullLanguage modu gerektirir (AppLocker/WDAC altinda betigi imzalayin veya izinli konuma koyun).')
    exit 4
}
$res = RunInventory
$report = $res[0]
$bugs = $res[1]
if ((-not $Quiet) -and (-not $JsonStdout)) { PrintSummary $report }
if ($JsonStdout) { [Console]::Out.WriteLine((ToJson $report)) }
$basePath = $null
if (-not $NoFiles) {
    $wo = WriteOutputs $report
    $basePath = [string]$wo[0]
    foreach ($p in $wo[1]) { Log ('[*] ' + [string]$p) }
}
if ($bugs.Count -gt 0) {
    Log ('[!] Betik calisirken {0} beklenmeyen hata olustu; ilgili alanlar eksik olabilir.' -f $bugs.Count)
    if ($basePath) {
        WriteText ($basePath + '_errors.log') (($bugs -join "`n") + "`n")
        Log ('[!] Ayrinti: ' + $basePath + '_errors.log')
    } else { foreach ($b in (Take $bugs 20)) { Log ('    ' + [string]$b) } }
}
if ($ExportSkillsBaseline) {
    try { ExportSkillsBaseline $report $ExportSkillsBaseline; Log ('[*] Skill baseline yazildi: ' + $ExportSkillsBaseline) }
    catch { Log ('[!] Skill baseline yazilamadi: ' + [string]$_.Exception.Message) }
}
if ($PostUrl) {
    $tok = $PostToken
    if (-not $tok) { $tok = $env:MCP_DISCOVERY_TOKEN }
    if (-not $tok) { $tok = $env:AI_INVENTORY_TOKEN }
    $hd = [ordered]@{ 'Content-Type' = 'application/json' }
    if ($tok) { $hd['Authorization'] = 'Bearer ' + $tok }
    $pr = HttpReq 'POST' $PostUrl $hd (PyJson $report) 20 2000
    if (($null -ne $pr) -and ([int]$pr['status'] -lt 400)) { Log ('[*] Rapor gonderildi: HTTP {0}' -f $pr['status']) }
    elseif ($null -ne $pr) { Log ('[!] Rapor gonderilemedi: HTTP {0}' -f $pr['status']) }
    else { Log '[!] Rapor gonderilemedi: baglanti kurulamadi' }
}
$sevc = $report['summary']['findings_by_severity']
if ([int](G $sevc 'critical') -gt 0) { exit 3 }
if ([int](G $sevc 'high') -gt 0) { exit 2 }
if ([int](G $sevc 'medium') -gt 0) { exit 1 }
exit 0
