# Portable tools folder

DFIRWorkbench searches this folder, each sub-folder and each sub-folder's `bin\` for the external programs its
modules run, before it searches `PATH`. Nothing here is committed (see `.gitignore`).

Example: The Sleuth Kit for Windows (used by `disk.tsk`)

1. Download the Windows zip from https://www.sleuthkit.org/sleuthkit/download.php
2. Unzip it here, so that you have `tools\sleuthkit-4.x.x-win32\bin\fls.exe`
3. Restart `python -m dfirworkbench serve` and check **Tools & Rules** (or run `python -m dfirworkbench tools`)

The same works for the YARA command-line release (`yara64.exe`); without it, `malware.yara` uses the
yara-python library that is already in the virtual environment. Use `DFIR_TOOLS_DIR` to point at another folder,
or `DFIR_TOOL_<NAME>` (for example `DFIR_TOOL_FLS`) to point at one executable.
