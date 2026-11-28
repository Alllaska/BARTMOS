# Bundled third-party tool: MinerSearch

This folder contains the unmodified official release of **MinerSearch v1.4.9.6**
(2026-10-15) by BlendLog, used by Sentinel as an *external* CPU-miner scanner.

| Item | Value |
|---|---|
| Source | https://github.com/BlendLog/MinerSearch/releases/tag/v1.4.9.6 |
| Archive | `MinerSearch_v1.4.9.6.zip` (381 244 bytes) |
| SHA-256 of `MinerSearch_v1.4.9.6.exe` | `CA2D42F25E1CFA51DB38E31239EF0CC0611AECEF903FC16E72EA4B5FEADC7AA7` |
| Runtime | .NET Framework 4.8 |
| License | MinerSearch EULA (see `eula.rtf` / `eula_ru.rtf`); not open source |

## How Sentinel uses it

`sentinel/engine/minersearch.py` starts the executable through the elevated
Sentinel service (the EXE requires administrator rights) with this fixed
command line:

```
MinerSearch_v1.4.9.6.exe -cm -a -nl -f -so
```

* `-cm` — console mode (machine-readable stdout)
* `-a` — accept the EULA non-interactively
* `-nl` — do not create MinerSearch logs, no telemetry
* `-f` — ignore previous scan state
* `-so` — **scan only**: MinerSearch never removes, quarantines or blocks anything

Sentinel parses the console output and shows the findings in the dashboard.
The full transcript of the last run is written to
`sentinel/data/minersearch_last_scan.log` (overwritten on every run).

## Updating

1. Download a newer official release archive.
2. Delete the contents of this folder and unpack the new release here.
3. Update the version/hash table above.
4. Run `sentinel/tests/unit/test_minersearch.py` and one live scan.

Do not modify the executable or DLLs. Sentinel treats this folder as a
read-only vendor payload.
