# Wegwerf-Prototyp für M5

Misst, ob sich zwei Geräte in verschiedenen Netzen nach §7.3 der Spec über das
öffentliche IPFS-Netz finden. Er gehört nicht zum Workspace und wird nicht nach
`main` gemergt.

**Was andere sehen:** Während der Messung stehen IP-Adresse und wechselnde
Peer-IDs im öffentlichen DHT, vermutlich bis zu 48 Stunden. Tabelle und
JSON-Datei enthalten weder Adressen noch Peer-IDs noch den Code.

## Bauen, auf beiden Geräten

    git clone --branch m5-prototype https://github.com/vaultecki/rust-splitp2p
    cd rust-splitp2p/prototypes/m5
    cargo build --release

## Messen

1. Auf einem Gerät `./target/release/m5 code` ausführen und den Code auf das
   andere übertragen.
2. Auf beiden `./target/release/m5 check` ausführen. Das dauert zwei Minuten.
   „DHT erreicht“ und „Eigener Eintrag veröffentlicht“ müssen „ja“ melden.
3. Auf beiden dieselbe Uhrzeit wählen, einige Minuten in der Zukunft:

       ./target/release/m5 run --code CODE --start 20:30 --network heimnetz
       ./target/release/m5 run --code CODE --start 20:30 --network mobilfunk

4. 50 Minuten warten. Keines der Geräte darf schlafen, unter Linux hilft
   `systemd-inhibit` vor dem Befehl.

Das Ergebnis liegt in `m5-heimnetz.json` und `m5-mobilfunk.json`.

## Abweichungen von §7.3

- Gesucht wird alle 15 Sekunden statt nach 0, 1, 2 und 5 Minuten. Die Spalte
  „Takt §7.3“ schätzt, wann der Fund mit dem Takt der Spec gekommen wäre. Sie
  bleibt leer, wenn das andere Gerät schneller war.
- DHT-Abfragen laufen mit 20 statt 3 Anfragen gleichzeitig, und ein
  Verbindungsversuch endet nach 3 Sekunden. Mit den Vorgaben von rust-libp2p
  dauerte die Veröffentlichung oft etwa eine Minute, weil viele DHT-Knoten
  nicht antworten.
- Die vier Bootstrap-Knoten werden nicht als Relay versucht, sie lehnten in
  den Vorversuchen jedes Mal ab.
