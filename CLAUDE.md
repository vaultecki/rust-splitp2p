# SplitP2P (Rust)

`docs/SPEC.md` ist maßgeblich. Lies sie vollständig, bevor du Code schreibst.
`docs/test-vectors.json` enthält Sollwerte für Format, Kryptografie und Aufteilung.

## Arbeitsweise

- Arbeite genau einen Meilenstein aus Spec §13 ab. Lege zuerst einen Plan vor und warte auf Zustimmung.
- Schreibe die Tests zu den Abnahmepunkten vor der Umsetzung.
- Passe niemals Testvektoren an, damit ein Test grün wird. Stimmt etwas nicht, halte an und zeige die Abweichung.
- Ist die Spec unklar oder widersprüchlich, frage nach. Ändere sie nicht stillschweigend.
- Prüfe APIs in der installierten Crate-Version (`cargo doc`, Quelltext), besonders bei libp2p und egui.
- Neue Abhängigkeiten kurz begründen.

## Befehle

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo deny check

## Nicht verhandelbar

- Geld ist immer Ganzzahl, nie `f64`.
- Der Saldo folgt `payer`, nicht dem Autor.
- Signierte `payload`-Bytes werden nie neu kodiert.
- Jede Abfrage von Gruppendaten verlangt eine `GroupId`.
- Kein `unwrap` oder `expect` auf Daten von außen, kein `unsafe`.
- Geheimnisse erscheinen nicht in Logs oder `Debug`.
- `splitp2p-core` kennt weder libp2p noch tokio.
