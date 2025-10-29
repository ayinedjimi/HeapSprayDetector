# 🚀 HeapSprayDetector


**Détecteur Forensics de Heap Spraying & Shellcode**
*Ayi NEDJIMI Consultants - WinToolsSuite Série 3*

---

## Vue d'ensemble

**HeapSprayDetector** détecte les techniques de heap spraying et shellcode en mémoire processus. Le heap spraying consiste à allouer de nombreuses régions mémoire contenant du shellcode pour augmenter la probabilité qu'une exploitation redirige l'exécution vers ces zones.

**Détections** :
- **Allocations larges** : Régions heap > 1MB avec patterns répétitifs
- **NOP sleds** : Séquences d'opcodes 0x90 (NOP) facilitant l'atterrissage
- **Egg hunters** : Tags répétés utilisés pour localiser shellcode
- **Shellcode patterns** : Signatures Win32 API (PEB access, GetProcAddress)
- **ROP gadgets** : Instructions `pop/ret`, `xchg/ret` pour exploitation
- **Entropie élevée** : Shellcode encodé/chiffré (entropie Shannon > 7.0)

- --


## ✨ Fonctionnalités Clés

### 1. Détection NOP Sled

**Principe** : Les NOP sleds (0x90 répétés) permettent à un exploit d'atterrir n'importe où dans la zone et de "glisser" jusqu'au shellcode réel.

**Algorithme** :
```cpp
bool DetectNopSled(const BYTE* data, SIZE_T size) {
    int nopCount = 0;
    for (SIZE_T i = 0; i < size; i++) {
        if (data[i] == 0x90) {  // NOP opcode x86
            nopCount++;
            if (nopCount > 100) return true;  // >100 NOPs consécutifs
        }
        else nopCount = 0;
    }
    return false;
}
```

**Cas d'usage** :
```
Scénario : Exploitation Use-After-Free dans navigateur
- Exploit alloue 1000 blocs de 1MB via JavaScript
- Chaque bloc : [NOP sled 900KB][Shellcode 100KB]
- HeapSprayDetector détecte 1000 régions avec NOP sleds
- Criticité: CRITIQUE
```

- --

### 2. Détection Egg Hunter

**Principe** : Un egg hunter est un petit stub shellcode qui scanne la mémoire à la recherche d'un "tag" unique marquant le début du shellcode principal.

**Pattern classique** :
```
w00tw00t (0x77303074 répété)
→ Utilisé par Metasploit egg hunter
```

**Algorithme** :
```cpp
// Chercher tag 32-bit répété au moins 10 fois dans fenêtre 1KB
DWORD tag1 = *(DWORD*)(data + i);
DWORD tag2 = *(DWORD*)(data + i + 4);
if (tag1 == tag2) {
    // Compter répétitions dans 1KB
    if (repeatCount > 10) → Egg hunter détecté!
}
```

- --

### 3. Calcul Entropie Shannon

**Principe** : L'entropie mesure le désordre des données. Shellcode encodé/chiffré a entropie élevée (7.0-8.0), données normales ont entropie ~4.0-6.0.

**Formule Shannon** :
```
H = -Σ p(x) * log2(p(x))
```

**Interprétation** :
- **0.0-4.0** : Données structurées (code normal, texte)
- **4.0-6.0** : Données mixtes (binaire légitime)
- **6.0-7.0** : Données compressées
- **7.0-8.0** : Données chiffrées/encodées (SUSPECT)

**Cas d'usage** :
```
Shellcode XOR-encodé :
- Entropie brute : 7.82
- Pattern détecté : Haute entropie (encodé)
- Criticité : ÉLEVÉE
```

- --

### 4. Détection Patterns Shellcode Win32

**Signatures communes** :
```asm
mov eax, fs:[0x30]    ; Accès PEB (Process Environment Block)
mov eax, [eax+0x0C]   ; Accès LDR (Loader Data)
call eax              ; Appel dynamique API
jmp eax               ; Saut indirect
```

**Heuristique** : Si 3+ patterns détectés dans même région → Shellcode probable

- --

### 5. Comptage ROP Gadgets

**Gadgets recherchés** :
- `pop reg; ret` (0x58-0x5F suivi 0xC3)
- `xchg reg,reg; ret` (0x87 + 0xC3)
- `ret` isolés (0xC3)

**Seuil** : >10 gadgets dans région → Probable ROP chain ou payload

- --


## Architecture Technique

### Structure `SuspiciousRegion`

```cpp
struct SuspiciousRegion {
    PVOID address;                  // Adresse base région
    SIZE_T size;                    // Taille région
    DWORD protection;               // PAGE_READWRITE, etc.
    double entropy;                 // Entropie Shannon [0.0-8.0]
    std::wstring patternDetected;   // Patterns détectés (NOP, Egg, etc.)
    std::wstring criticality;       // CRITIQUE/ÉLEVÉE/MOYENNE
};
```

### Calcul Criticité

```cpp
int score = 0;
if (pattern.contains("NOP sled")) score += 3;
if (pattern.contains("Egg hunter")) score += 4;
if (pattern.contains("Shellcode patterns")) score += 5;
if (entropy > 7.5) score += 4;

if (score >= 8) → CRITIQUE
else if (score >= 5) → ÉLEVÉE
else → MOYENNE
```

- --


## 🚀 Utilisation

### Compilation

```batch
go.bat
```

### Interface

1. **Sélectionner processus** : Liste déroulante
2. **Scanner Processus** : Analyse complète (5-30s selon processus)
3. **Dump Région** : Sauvegarder région suspecte en .bin
4. **Exporter CSV** : Rapport forensics

### Interprétation Résultats

**Exemple détection** :
```
Adresse: 0x12340000
Taille: 2048 KB
Protection: RW
Entropie: 7.65
Pattern: NOP sled; Shellcode patterns; Haute entropie (encodé);
Criticité: CRITIQUE
```

**Actions** :
1. Dumper région : `heapspray_1337_12340000.bin`
2. Analyser avec scdbg :
   ```bash
   scdbg.exe /f heapspray_1337_12340000.bin /s -1
   ```
3. Désassembler avec IDA Pro
4. Extraire IoCs (IP C2, domaines)

- --


## Scénarios Forensics

### Scénario 1 : Exploit Kit Drive-By Download

**Contexte** : Utilisateur infecté après visite site compromis

**Workflow** :
1. Identifier processus navigateur (chrome.exe, msedge.exe)
2. Scanner avec HeapSprayDetector
3. Détections attendues :
   - Multiple régions 1-2MB avec NOP sleds
   - Entropie élevée (shellcode encodé)
   - Shellcode patterns Win32 API
4. Dumper régions CRITIQUE
5. Analyse shellcode → Identifier famille exploit (CVE-2024-xxxx)
6. Corrélation réseau pour C2 extraction

### Scénario 2 : Analyse Malware Document Weaponized

**Contexte** : Document Word malveillant (macro VBA)

**Workflow** :
1. Ouvrir document dans VM isolée
2. Scanner processus WINWORD.EXE après 10 secondes
3. Détections :
   - Région RW avec egg hunter (w00tw00t)
   - Shellcode Meterpreter patterns
4. Dump région → Analyse pour identifier stage payload

- --


## Références

### Techniques

- **Heap Spraying** : [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/)
- **Shellcode Encoding** : [MITRE ATT&CK T1027.009](https://attack.mitre.org/techniques/T1027/009/)

### Outils Complémentaires

| Outil | Usage |
|-------|-------|
| **scdbg** | Émulation shellcode |
| **IDA Pro** | Désassemblage |
| **YARA** | Pattern matching |
| **Volatility** | Memory forensics |

- --


## Support

**Développé par** : Ayi NEDJIMI Consultants
**Série** : WinToolsSuite - Forensics Mémoire & Processus (4/6)

- --

*Dernière mise à jour : 2025-10-20*


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>