# Chimera Reconstitution Engine

**Binary Reconstitution Framework for x86_64 ELF Binaries**

![Chimera Banner](https://img.shields.io/badge/Status-Experimental-red)
![Platform](https://img.shields.io/badge/Platform-Linux_x64-blue)
![Python](https://img.shields.io/badge/Python-3.8%2B-green)

Chimera is a sophisticated binary transformation framework designed for deep semantic deconstruction, multi-layer obfuscation, and pristine reassembly of x86_64 ELF executables. Unlike traditional packers that simply compress or encrypt the payload, Chimera disassembles the target binary into a high-fidelity Intermediate Representation (IR), applies generative polymorphic transformations, and rebuilds a completely new binary from the ground up.

---

## 🏗️ Architecture

The Chimera pipeline consists of six distinct phases:

1.  **Frontend (Deconstruction):**
    *   **ELF Parser:** Uses LIEF to extract structural metadata (segments, sections, symbols).
    *   **Disassembler:** Uses Capstone to recover functions and build Control Flow Graphs (CFGs).
    *   **Liveness Analysis:** Computes register gen/kill sets for safe instruction substitution.

2.  **Transformation (Obfuscation):**
    *   **Polymorphic Engine:** Replaces instructions with functionally equivalent, syntactically unique sequences using cryptographic randomness.
    *   **Control Flow Flattening (CFF):** (Optional) Restructures critical functions to hide execution logic.
    *   **Data Protection:** (Optional) Moves sensitive strings and constants to a secure vault and encrypts them.

3.  **Backend (Reassembly):**
    *   **Layout Engine:** Calculates new segment/section sizes and assigns virtual addresses.
    *   **Reference Patcher:** Updates all internal pointers (calls, jumps, RIP-relative data) to match the new layout.
    *   **ELF Emitter:** Generates the final executable file with valid headers and permissions.

---

## 🚀 Installation & Setup

### Prerequisites

*   **OS:** Linux (x86_64)
*   **Python:** 3.8 or higher
*   **System Libraries:**
    *   `libkeystone` (for assembly)
    *   `libcapstone` (for disassembly)

### Step-by-Step Guide

1.  **Clone the Repository:**
    ```bash
    git clone https://github.com/your-username/chimera.git
    cd chimera
    ```

2.  **Install Python Dependencies:**
    It is recommended to use a virtual environment.
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    ```

    *If `requirements.txt` is missing, manually install:*
    ```bash
    pip install lief capstone keystone-engine
    ```

3.  **Verify Installation:**
    Run the main script to see the help menu.
    ```bash
    python3 chimera.py --help
    ```

---

## 🛠️ Usage

Chimera operates on standard ELF binaries. It does not support PIE (Position Independent Executables) input in this version, but generates standard executable outputs.

### Basic Usage

Obfuscate a binary using default settings:

```bash
python3 chimera.py --input ./target_binary --output ./target.obfuscated
```

### Advanced Usage

Target specific functions for heavy obfuscation and enable verbose logging:

```bash
python3 chimera.py \
  --input ./payload \
  --output ./payload.secure \
  --cff-functions main,auth_check,connect_c2 \
  --verbose \
  --log audit_log.json
```

### Command Line Arguments

| Argument | Description |
| :--- | :--- |
| `-i`, `--input` | Path to the input x86_64 ELF binary (Required). |
| `-o`, `--output` | Path for the output binary. Defaults to `[input].sanitized.elf`. |
| `-p`, `--profile` | Path to a JSON profile configuration file (see below). |
| `-c`, `--cff-functions` | Comma-separated list of function names to apply Control Flow Flattening to. |
| `-l`, `--log` | Path to write the JSON transformation audit log. |
| `-v`, `--verbose` | Enable debug-level logging to console. |
| `--no-banner` | Suppress the ASCII art banner. |

### Configuration Profiles

You can control the intensity of obfuscation using a JSON profile:

```json
{
  "obfuscation": {
    "polymorph_intensity": 0.9,
    "cff_enabled": true,
    "opaque_predicate_density": 0.4,
    "junk_insertion_ratio": 0.3
  },
  "data_protection": {
    "encrypt_strings": true,
    "cipher": "AES-256-CBC"
  }
}
```

---

## 🧩 Building a Standalone Executable

To distribute Chimera as a single binary (without requiring Python/dependencies on the target machine), use PyInstaller:

1.  **Install PyInstaller:**
    ```bash
    pip install pyinstaller
    ```

2.  **Build:**
    ```bash
    pyinstaller --onefile --name chimera_engine chimera.py
    ```

3.  **Run:**
    The binary will be in `dist/chimera_engine`.
    ```bash
    ./dist/chimera_engine --help
    ```

---

## ⚠️ Disclaimer

This tool is intended for **educational purposes and authorized security research only**. The authors are not responsible for any misuse of this software. Always ensure you have permission to analyze or modify any binary you target.
