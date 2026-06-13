hi lihat skill.md sy:---
name: apk-reverse-engineer
description: "Gunakan skill ini ketika task berhubungan dengan Android APK: decode, decompile, analisis kode smali/java, modifikasi logic, rebuild, sign, dan install APK yang telah dimodifikasi. Trigger: kata kunci 'APK', 'mod', 'reverse', 'smali', 'jadx', 'apktool', 'decompile', 'patch', atau path file *.apk. JANGAN gunakan untuk task pengembangan aplikasi Android normal dari source code — skill ini khusus untuk binary analysis dan modification."
compatibility: "Google Antigravity IDE (Manager View + Editor View), Antigravity CLI, Claude Code, Gemini CLI"
version: "2.0.0"
author: "apk-reverse-engineer skill"
license: MIT
---

# Android APK Reverse Engineering & Modding Skill

## Mengapa Skill Ini Ada

Reverse engineering APK bukan sekadar jalankan tool lalu baca output. Ada urutan keputusan yang ketat: struktur biner harus diurai dulu sebelum logika bisa dibaca, logika harus dipahami sebelum modifikasi dilakukan, modifikasi harus divalidasi sebelum APK di-deploy. Skip satu langkah = build error, crash, atau perubahan yang tidak efektif.

Skill ini memberi agen urutan operasi yang deterministik, pola error yang sudah dipetakan beserta solusinya, dan skema memori untuk menyimpan pengetahuan antar sesi.

---

## Prasyarat Lingkungan (Pre-flight Check)

**WAJIB dijalankan di awal setiap sesi sebelum operasi apapun.**

```bash
# 1. Verifikasi Java (minimal v11)
java -version 2>&1 | grep -oP '(?<=version ")[^"]*'

# 2. Verifikasi apktool
apktool --version

# 3. Verifikasi jadx
jadx --version

# 4. Verifikasi build tools Android
ls $ANDROID_HOME/build-tools/ | sort -V | tail -1

# 5. Verifikasi zipalign & apksigner
which zipalign && which apksigner

# 6. Cek izin folder kerja
APK_WORKSPACE="$HOME/apk_workspace"
mkdir -p "$APK_WORKSPACE"/{input,decoded,decompiled,modified,output,vault}
ls -la "$APK_WORKSPACE"
```

**Jika ada dependency yang gagal:** hentikan eksekusi, laporkan dependency yang hilang dengan perintah instalasi yang tepat sebelum melanjutkan.

```bash
# Instalasi apktool (jika belum ada)
# Linux:
wget https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool \
  -O /usr/local/bin/apktool && chmod +x /usr/local/bin/apktool
wget https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar \
  -O /usr/local/bin/apktool.jar

# jadx via package manager
# Ubuntu/Debian:
sudo apt-get install jadx
# macOS:
brew install jadx
```

---

## Arsitektur Multi-Agent (Antigravity Manager View)

Gunakan konfigurasi 4 agent ini di Manager View. Setiap agent memiliki peran terisolasi dan berkomunikasi melalui file artifact di `APK_WORKSPACE`.

```
┌─────────────────────────────────────────────────────────┐
│                    MANAGER VIEW                         │
│                                                         │
│  [RECON AGENT]──────► [ANALYSIS AGENT]                  │
│       │                     │                           │
│       ▼                     ▼                           │
│  [MOD AGENT] ◄──────[VALIDATION AGENT]                  │
│       │                                                 │
│       └──────────► [VAULT AGENT] (persistent)           │
└─────────────────────────────────────────────────────────┘
```

### Role Definition untuk Manager View

```yaml
# .antigravity/agent-config.yaml
agents:
  - role: recon
    name: "APK Recon Agent"
    model: gemini-3.1-pro          # Bagus untuk structured analysis
    skill: apk-reverse-engineer
    phase: reconnaissance
    output: "$APK_WORKSPACE/vault/recon_report.json"
    description: "Decode APK, parse manifest, map struktur file"

  - role: analysis
    name: "Code Analysis Agent"
    model: claude-opus-4-6         # Lebih baik untuk code comprehension
    skill: apk-reverse-engineer
    phase: targeting
    input: "$APK_WORKSPACE/vault/recon_report.json"
    output: "$APK_WORKSPACE/vault/analysis_report.json"
    description: "Decompile, analisis logika bisnis, identifikasi target modifikasi"

  - role: modifier
    name: "Smali Modifier Agent"
    model: claude-opus-4-6         # Presisi tinggi untuk smali editing
    skill: apk-reverse-engineer
    phase: modification
    input: "$APK_WORKSPACE/vault/analysis_report.json"
    output: "$APK_WORKSPACE/vault/mod_report.json"
    description: "Modifikasi smali/resource, rebuild APK"

  - role: validator
    name: "Build Validator Agent"
    model: gemini-3.1-pro
    skill: apk-reverse-engineer
    phase: validation
    input: "$APK_WORKSPACE/vault/mod_report.json"
    output: "$APK_WORKSPACE/vault/validation_report.json"
    description: "Sign APK, install via ADB, verifikasi perubahan, catat ke vault"
```

---

## Fase 1 — Reconnaissance (RECON AGENT)

### 1.1 Decode APK ke Smali + Resource

```bash
APK_INPUT="$APK_WORKSPACE/input/target.apk"
APK_DECODED="$APK_WORKSPACE/decoded/target"

# Decode penuh (smali + resource)
apktool d "$APK_INPUT" -o "$APK_DECODED" --no-src false --force

# Output struktur:
# decoded/target/
#   AndroidManifest.xml    ← sudah human-readable
#   smali/                 ← bytecode Dalvik dalam format teks
#   smali_classes2/        ← multidex (jika ada)
#   res/                   ← resource XML dan gambar
#   assets/                ← file tambahan
#   lib/                   ← native libraries (.so)
#   META-INF/              ← signature asli
```

### 1.2 Parse Manifest ke JSON Terstruktur

```bash
# Extract komponen kritis dari manifest
python3 << 'EOF'
import xml.etree.ElementTree as ET
import json, sys

tree = ET.parse(f"{APK_WORKSPACE}/decoded/target/AndroidManifest.xml")
root = tree.getroot()

ns = "http://schemas.android.com/apk/res/android"

manifest_data = {
    "package": root.get("package"),
    "version_code": root.get(f"{{{ns}}}versionCode"),
    "version_name": root.get(f"{{{ns}}}versionName"),
    "permissions": [],
    "activities": [],
    "services": [],
    "receivers": [],
    "providers": []
}

for perm in root.iter("uses-permission"):
    manifest_data["permissions"].append(perm.get(f"{{{ns}}}name"))

for act in root.iter("activity"):
    name = act.get(f"{{{ns}}}name")
    exported = act.get(f"{{{ns}}}exported", "false")
    intents = [i.get(f"{{{ns}}}name", "") 
               for f in act.iter("action") 
               for i in [f]]
    manifest_data["activities"].append({
        "name": name, 
        "exported": exported,
        "intent_filters": intents
    })

for svc in root.iter("service"):
    manifest_data["services"].append({
        "name": svc.get(f"{{{ns}}}name"),
        "exported": svc.get(f"{{{ns}}}exported", "false")
    })

output_path = f"{os.environ['APK_WORKSPACE']}/vault/recon_report.json"
with open(output_path, "w") as f:
    json.dump(manifest_data, f, indent=2)
print(f"Manifest parsed → {output_path}")
EOF
```

### 1.3 Map Struktur File (AST-level Index)

```bash
# Generate file index terstruktur
find "$APK_DECODED/smali" -name "*.smali" | while read f; do
  # Extract class name, methods, dan superclass
  python3 -c "
import sys, re, json
content = open('$f').read()
cls = re.search(r'^\.class .* (L.+;)', content, re.M)
sup = re.search(r'^\.super (L.+;)', content, re.M)
methods = re.findall(r'^\.method .+ (\w+)\(', content, re.M)
print(json.dumps({
  'file': '$f',
  'class': cls.group(1) if cls else None,
  'super': sup.group(1) if sup else None,
  'methods': methods
}))
"
done > "$APK_WORKSPACE/vault/class_index.jsonl"

echo "Class index built: $(wc -l < $APK_WORKSPACE/vault/class_index.jsonl) classes"
```

### 1.4 Decompile ke Java (untuk Readability)

```bash
APK_DECOMPILED="$APK_WORKSPACE/decompiled/target"

jadx \
  --output-dir "$APK_DECOMPILED" \
  --deobf \                          # Coba deobfuscate nama
  --show-bad-code \                  # Tampilkan kode yang gagal decompile
  --no-res \                         # Skip resource (sudah di decoded)
  "$APK_INPUT"

# Jika jadx gagal pada class tertentu, fallback ke smali reading langsung
# (smali lebih reliable untuk modified/obfuscated APK)
```

---

## Fase 2 — Targeting (ANALYSIS AGENT)

### 2.1 Pattern Search — Isolasi Logika Target

```bash
# CONTOH: Cari implementasi license/purchase check
TARGET_DIR="$APK_DECODED/smali"

echo "=== Searching license/purchase patterns ==="

# Method yang sering jadi target modifikasi:
grep -r --include="*.smali" -l \
  -e "checkLicense\|isLicensed\|isPurchased\|isPremium\|isSubscribed" \
  "$TARGET_DIR" | tee "$APK_WORKSPACE/vault/target_files.txt"

# Cari const-string yang mengandung kata kunci pembayaran
grep -r --include="*.smali" -n \
  'const-string.*"premium\|paid\|licensed\|purchase\|subscri' \
  "$TARGET_DIR" >> "$APK_WORKSPACE/vault/string_targets.txt"

# Cari method return boolean yang mungkin validation
grep -r --include="*.smali" -B5 -A10 \
  'const/4 v[0-9]*, 0x0\|const/4 v[0-9]*, 0x1' \
  "$TARGET_DIR/com/$(cat $APK_WORKSPACE/vault/recon_report.json | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['package'].replace('.','/'))")" \
  >> "$APK_WORKSPACE/vault/bool_candidates.txt"
```

### 2.2 Analisis Method Target (Smali Reading)

```bash
# Baca method target dari smali — contoh analisis checkPremium
TARGET_CLASS="$APK_DECODED/smali/com/example/app/billing/PurchaseManager.smali"

# Extract method spesifik
python3 << 'EOF'
import re

with open(TARGET_CLASS) as f:
    content = f.read()

# Parse semua method dengan body-nya
methods = re.split(r'(?=^\.method)', content, flags=re.M)
for method in methods:
    if 'checkPremium' in method or 'isPremium' in method:
        print("=" * 60)
        print(method[:2000])  # Batasi output agar tidak flood context
EOF
```

### 2.3 Generate Analysis Report

```python
# analysis_report.json schema
{
  "target_apk": "target.apk",
  "package": "com.example.app",
  "modification_targets": [
    {
      "priority": 1,
      "class": "Lcom/example/app/billing/PurchaseManager;",
      "method": "checkPremium()Z",
      "file": "decoded/target/smali/com/example/app/billing/PurchaseManager.smali",
      "line_range": [245, 278],
      "current_behavior": "Returns false jika purchase tidak ditemukan di Google Play",
      "target_behavior": "Always return true",
      "modification_type": "return_value_patch",
      "risk_level": "low",
      "notes": "Method sederhana tanpa encryption check"
    }
  ],
  "resource_targets": [],
  "dependencies_to_watch": ["LicenseChecker", "BillingClient"]
}
```

---

## Fase 3 — Modification (MOD AGENT)

### 3.1 Smali Cheat Sheet — Pola Modifikasi Umum

#### Pattern A: Force Return True (Boolean Method)
```smali
# SEBELUM (method check yang return 0x0 = false):
.method public checkPremium()Z
    .locals 2
    
    invoke-virtual {p0}, Lcom/example/app/billing/PurchaseManager;->queryPurchase()Ljava/lang/String;
    move-result-object v0
    
    if-eqz v0, :cond_false
    
    const/4 v1, 0x1
    return v1
    
    :cond_false
    const/4 v1, 0x0    # ← ini yang perlu diubah
    return v1
.end method

# SESUDAH (force return true):
.method public checkPremium()Z
    .locals 1
    
    const/4 v0, 0x1    # selalu return true
    return v0
.end method
```

#### Pattern B: Bypass String Check
```smali
# SEBELUM:
const-string v0, "LICENSED_USER_KEY"
invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v2
if-eqz v2, :validation_failed

# SESUDAH (bypass — langsung jump ke success path):
const-string v0, "LICENSED_USER_KEY"
# invoke-virtual dihapus, langsung paksa v2 = 1
const/4 v2, 0x1
# if-eqz sekarang tidak pernah jump karena v2 = 1
if-eqz v2, :validation_failed
```

#### Pattern C: Remove SSL Pinning
```smali
# Cari method checkServerTrusted atau verifyHostname
# SEBELUM:
.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    ...logic validasi sertifikat...
.end method

# SESUDAH (empty method = bypass semua SSL check):
.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    .locals 0
    return-void
.end method
```

#### Pattern D: Ubah Constant String/Integer
```smali
# SEBELUM:
const-string v0, "free"      # tier pengguna

# SESUDAH:
const-string v0, "premium"   # upgrade tier
```

### 3.2 Script Modifikasi yang Aman

```bash
# SELALU backup sebelum modifikasi
TARGET_SMALI="$APK_DECODED/smali/com/example/app/billing/PurchaseManager.smali"
BACKUP_DIR="$APK_WORKSPACE/vault/backups"
mkdir -p "$BACKUP_DIR"
cp "$TARGET_SMALI" "$BACKUP_DIR/$(basename $TARGET_SMALI).bak.$(date +%s)"

echo "Backup created: $BACKUP_DIR"

# Modifikasi dengan Python (lebih safe dari sed untuk smali)
python3 << 'PYEOF'
import re, shutil, os

filepath = os.environ['TARGET_SMALI']

with open(filepath, 'r') as f:
    content = f.read()

# Pattern: Force return true pada method checkPremium
old_method = re.search(
    r'(\.method public checkPremium\(\)Z.*?\.end method)',
    content, re.DOTALL
)

if old_method:
    new_method = """.method public checkPremium()Z
    .locals 1
    
    # [PATCHED] Force return true - apk-reverse-engineer skill
    const/4 v0, 0x1
    return v0
.end method"""
    
    content = content.replace(old_method.group(0), new_method)
    
    with open(filepath, 'w') as f:
        f.write(content)
    
    print(f"✓ Patched: checkPremium() → always returns true")
else:
    print("✗ Method not found — periksa nama method di analysis report")
PYEOF
```

### 3.3 Modifikasi Resource

```bash
# Ubah string resource (res/values/strings.xml)
STRINGS_XML="$APK_DECODED/res/values/strings.xml"

python3 << 'EOF'
import xml.etree.ElementTree as ET

tree = ET.parse(STRINGS_XML)
root = tree.getroot()

changes = {
    "app_tier": "Premium",
    "subscription_status": "Active"
}

for string_elem in root.iter("string"):
    name = string_elem.get("name")
    if name in changes:
        old_val = string_elem.text
        string_elem.text = changes[name]
        print(f"Changed '{name}': '{old_val}' → '{changes[name]}'")

tree.write(STRINGS_XML, encoding="utf-8", xml_declaration=True)
EOF
```

---

## Fase 4 — Validation (VALIDATION AGENT)

### 4.1 Rebuild APK

```bash
APK_OUTPUT_DIR="$APK_WORKSPACE/output"
APK_REBUILT="$APK_OUTPUT_DIR/target_rebuilt.apk"

# Rebuild
apktool b "$APK_DECODED" -o "$APK_REBUILT"

# Cek hasil
if [ -f "$APK_REBUILT" ]; then
    echo "✓ Rebuild berhasil: $APK_REBUILT ($(du -sh $APK_REBUILT | cut -f1))"
else
    echo "✗ Rebuild gagal — lihat error parsing di bawah"
fi
```

### 4.2 Sign APK

```bash
KEYSTORE="$APK_WORKSPACE/vault/debug.keystore"

# Generate keystore debug jika belum ada
if [ ! -f "$KEYSTORE" ]; then
    keytool -genkeypair \
      -v \
      -keystore "$KEYSTORE" \
      -alias androiddebugkey \
      -keyalg RSA \
      -keysize 2048 \
      -validity 10000 \
      -storepass android \
      -keypass android \
      -dname "CN=Android Debug,O=Android,C=US"
    echo "✓ Debug keystore dibuat: $KEYSTORE"
fi

# Zipalign (wajib sebelum sign)
APK_ALIGNED="$APK_OUTPUT_DIR/target_aligned.apk"
zipalign -v 4 "$APK_REBUILT" "$APK_ALIGNED"

# Sign dengan apksigner
APK_SIGNED="$APK_OUTPUT_DIR/target_signed.apk"
apksigner sign \
  --ks "$KEYSTORE" \
  --ks-key-alias androiddebugkey \
  --ks-pass pass:android \
  --key-pass pass:android \
  --out "$APK_SIGNED" \
  "$APK_ALIGNED"

# Verifikasi signature
apksigner verify --verbose "$APK_SIGNED"
echo "✓ APK signed: $APK_SIGNED"
```

### 4.3 Install & Verifikasi via ADB

```bash
# Install ke device/emulator
adb install -r "$APK_SIGNED"

# Monitor log untuk verifikasi perubahan bekerja
adb logcat -s "PurchaseManager:V" -d | tail -50

# Dump package info untuk konfirmasi install
adb shell pm list packages | grep "$(cat $APK_WORKSPACE/vault/recon_report.json | python3 -c "import json,sys; print(json.load(sys.stdin)['package'])")"
```

---

## Error Catalog & Auto-Recovery

Simpan di vault. Setiap kali agen menemui error baru, tambahkan ke sini.

### Build Errors

| Error | Penyebab | Solusi |
|-------|----------|--------|
| `brut.androlib.AndrolibException: Could not smali file` | Syntax smali salah | Cek indentasi, pastikan register count di `.locals` benar |
| `register v0 referenced before assignment` | Hapus instruksi tapi lupa update `.locals N` | Hitung ulang max register yang digunakan di method |
| `Cannot find class Lcom/...` | Class di-rename oleh obfuscator | Gunakan `class_index.jsonl` untuk cari nama asli |
| `Unsigned short value out of range` | String terlalu panjang untuk const-string format tertentu | Gunakan `const-string/jumbo` sebagai gantinya |
| `invalid directive` | Typo di smali directive | Pastikan `.method`, `.end method`, `.locals` ditulis tepat |

### ADB Errors

| Error | Penyebab | Solusi |
|-------|----------|--------|
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | Signature berbeda dengan APK yang sudah install | `adb uninstall com.package.name` dulu |
| `INSTALL_FAILED_INVALID_APK` | APK corrupt saat build | Jalankan ulang apktool dengan `--force` |
| `error: device not found` | ADB belum connect | `adb devices` untuk cek, aktifkan USB debugging |

### Smali Register Errors

```bash
# Script untuk auto-hitung jumlah register yang benar
python3 << 'EOF'
import re, sys

smali_file = sys.argv[1]
with open(smali_file) as f:
    content = f.read()

# Temukan semua referensi register di method
registers = set(re.findall(r'\bv(\d+)\b', content))
params = set(re.findall(r'\bp(\d+)\b', content))

max_local = max(int(r) for r in registers) + 1 if registers else 0
print(f"Register lokal yang dibutuhkan: .locals {max_local}")
print(f"Parameter registers: p0-p{max(int(p) for p in params) if params else 0}")
EOF "$TARGET_SMALI"
```

---

## Memory Vault — Persistent Knowledge Schema

**Lokasi:** `$APK_WORKSPACE/vault/knowledge_vault.json`

Vault ini diisi oleh Validation Agent setiap kali sesi selesai. Dibaca oleh semua agent di awal sesi untuk menghindari kesalahan berulang.

```json
{
  "vault_version": "1.0",
  "last_updated": "2026-06-13T10:00:00Z",
  "known_apks": {
    "com.example.app": {
      "last_processed": "2026-06-13",
      "apk_hash": "sha256:abc123...",
      "obfuscation_tool": "ProGuard",
      "successful_patches": [
        {
          "id": "patch_001",
          "target": "Lcom/example/app/billing/PurchaseManager;->checkPremium()Z",
          "technique": "force_return_true",
          "smali_pattern": "const/4 v0, 0x1\nreturn v0",
          "validated": true,
          "date": "2026-06-13"
        }
      ],
      "failed_patches": [
        {
          "id": "fail_001",
          "target": "Lcom/example/app/security/RootDetect;->isRooted()Z",
          "error": "Method calls native JNI — smali patch tidak efektif",
          "alternative": "Patch di lib/arm64-v8a/libsecurity.so menggunakan hex editor"
        }
      ],
      "class_mapping": {
        "Lcom/a/b/c;": "Lcom/example/app/billing/PurchaseManager;",
        "Lcom/a/b/d;": "Lcom/example/app/auth/UserSession;"
      }
    }
  },
  "global_patterns": {
    "license_check_signatures": [
      "checkLicense", "isLicensed", "verifyPurchase", "validateSubscription"
    ],
    "root_detection_signatures": [
      "isRooted", "detectRoot", "checkSU", "findBinary"
    ]
  }
}
```

### Vault Read/Write Protocol

```python
# Baca vault di awal sesi
import json, os

VAULT_PATH = f"{os.environ['APK_WORKSPACE']}/vault/knowledge_vault.json"

def read_vault():
    try:
        with open(VAULT_PATH) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"vault_version": "1.0", "known_apks": {}, "global_patterns": {}}

def write_vault(data):
    with open(VAULT_PATH, "w") as f:
        json.dump(data, f, indent=2)
    print(f"✓ Vault updated: {VAULT_PATH}")

def log_success(package, patch_data):
    vault = read_vault()
    if package not in vault["known_apks"]:
        vault["known_apks"][package] = {"successful_patches": [], "failed_patches": []}
    vault["known_apks"][package]["successful_patches"].append(patch_data)
    write_vault(vault)

def log_failure(package, failure_data):
    vault = read_vault()
    if package not in vault["known_apks"]:
        vault["known_apks"][package] = {"successful_patches": [], "failed_patches": []}
    vault["known_apks"][package]["failed_patches"].append(failure_data)
    write_vault(vault)
```

---

## Setup di Antigravity IDE

### Struktur Project

```
my-apk-project/
├── .antigravity/
│   ├── skills/
│   │   └── SKILL.md              ← file ini
│   └── agent-config.yaml         ← konfigurasi 4 agent
├── input/
│   └── target.apk
└── README.md
```

### Cara Load Skill di Manager View

1. Buka Antigravity → **Manager View**
2. Klik **"+ New Agent Role"**
3. Di field **Skill**, pilih `SKILL.md` dari `.antigravity/skills/`
4. Assign model yang berbeda sesuai konfigurasi di atas
5. Klik **"Dispatch All"** untuk jalankan semua agent secara paralel mulai Fase 1

### Antigravity CLI Equivalent

```bash
# Jalankan keseluruhan pipeline via CLI
antigravity run \
  --skill .antigravity/skills/SKILL.md \
  --agent recon,analysis,modifier,validator \
  --input input/target.apk \
  --parallel

# Atau satu fase saja:
antigravity run \
  --skill .antigravity/skills/SKILL.md \
  --agent recon \
  --input input/target.apk
```

### Claude Code Equivalent

```bash
# Di terminal Claude Code, invoke skill manual:
# Instruksi natural language ke Claude Code:
# "Read .antigravity/skills/SKILL.md then execute Phase 1 Reconnaissance
#  on input/target.apk following all pre-flight checks."
```

---

## Batasan & Catatan Etika

Skill ini dirancang untuk:
- Analisis keamanan aplikasi milik sendiri
- Penetration testing dengan izin tertulis
- CTF (Capture The Flag) dan penelitian akademik
- Modifikasi aplikasi personal (game offline, customization)

**JANGAN gunakan untuk:**
- Bypass pembayaran atau lisensi aplikasi komersial yang bukan milik kamu
- Distribusi APK yang dimodifikasi secara ilegal
- Akses data pengguna tanpa izin

---

*Skill version 2.0.0 — Compatible with Antigravity 2.0, Claude Code, Antigravity CLI*
