# SplitP2P in Rust: Spezifikation

Version 1.10, Stand 25.12.2026. Vorlage war `vaultecki/py-splitp2p`, Commit `eec7f35`. Die Trennung von Profil, Gruppen und Mitgliedern folgt `vaultecki/android-splitp2p`, Commit `4a501ab`.

SplitP2P teilt gemeinsame Ausgaben einer Gruppe auf, ohne zentralen Server für die Daten. Jedes Gerät hält den vollständigen Stand der Gruppe und gleicht ihn verschlüsselt mit den anderen Geräten ab.

**MUSS** ist verbindlich. **SOLL** darf mit Begründung im Commit abweichen. Bezeichner im Code sind englisch.

## 1. Festgelegte Entscheidungen

| Thema | Entscheidung |
|---|---|
| Zielplattform | Desktop (Linux, Windows, macOS) mit egui. Der Kern bleibt für Android über UniFFI anbindbar. |
| Netzwerk | rust-libp2p. Im WLAN über mDNS, im Internet über das öffentliche IPFS-Netz (Bootstrap-Knoten und DHT). Ein eigener Relay- und Rendezvous-Server ist optional. |
| Änderungsrechte | Nur wer einen Eintrag erfasst hat, darf ihn ändern oder löschen. Das wird beim Empfang geprüft. |
| Altdaten | Neues Format, kein Import, keine Kompatibilität mit der Python-Version |
| Repository | Neues Repository, Lizenz Apache-2.0 wie bisher |

### Nicht Teil dieser Version

- Android-App, Kamera-Scan
- Teilnehmer ohne eigene App
- Austreten, Ausschließen von Mitgliedern, Wechsel des Gruppenschlüssels (Begründung in §5.8)
- Backup, Wiederherstellung und Umzug einer Identität auf ein anderes Gerät (§5.8)
- Dieselbe Identität gleichzeitig auf mehreren Geräten
- Mehrere Zahler pro Ausgabe, wiederkehrende Ausgaben

## 2. Begriffe

- **Gruppe:** Alle, die dasselbe Gruppengeheimnis besitzen. Eine Gruppe hat genau eine unveränderliche Währung.
- **Profil:** Die eigene Person auf diesem Gerät, unabhängig von Gruppen. Wird nie übertragen.
- **Mitglied:** Ein Ed25519-Signaturschlüssel, der in einer Gruppe einen Mitgliedseintrag veröffentlicht hat. Mitgliedschaft und Name gelten je Gruppe. Wer die Einladung hat, trägt sich selbst ein; eine Freigabe durch andere gibt es nicht.
- **Autor:** Das Mitglied, das einen Eintrag signiert hat. Das ist nicht zwingend der Zahler.
- **Eintrag (Record):** Signierter Datensatz mit fester ID und steigender Revision.
- **Server:** Optional, selbst betrieben. Vermittelt Verbindungen. Er kennt kein Gruppengeheimnis und speichert keine Gruppendaten.

## 3. Lehren aus der Python-Version

Diese Fehler dürfen nicht wiederkehren. Zu jeder Zeile MUSS es einen Test geben.

| Verhalten bisher | Regel jetzt |
|---|---|
| Der Saldo schreibt den Betrag dem Autor gut statt dem gewählten Zahler | Nur `payer` zählt (§8) |
| Wer eine fremde Zahlung löscht, sieht sie nur lokal verschwinden | Fremde Einträge sind im Kern nicht änderbar (§5.3) |
| Empfänger übernehmen Änderungen fremder Autoren | Der Autor ist Teil des Primärschlüssels (§5.3) |
| Der Sync schickt Splits, Kommentare und Anhänge anderer Gruppen mit | Jede Abfrage ist an eine Gruppe gebunden (§6.4, §7.6) |
| Felder werden zum Signieren mit `\|` verbunden | Signiert werden die übertragenen Bytes selbst (§5.2) |
| Aufteilungen kommen getrennt von der Ausgabe an | Aufteilung und Anhänge sind Teil der Ausgabe (§5.5) |
| Gruppen sind nach Namen gespeichert, gleiche Namen überschreiben sich | Schlüssel ist die Gruppen-ID (§9) |
| Sync-Anfragen werden mit einem Lesevorgang bis 64 KB gelesen | Längenpräfix und feste Obergrenze (§7.5) |
| Die App verbindet sich mit Bootstrap-Knoten, sucht dort aber nie nach der Gruppe | Suche über einen DHT-Eintrag je Gruppe (§7.3) |
| IPFS-Knoten zählen als Gruppengeräte | Erst ein gültiges `Hello` macht einen Peer zum Gruppengerät (§7.5) |
| Peer-ID ist bei jedem Start neu | Der Netzwerkschlüssel ist dauerhaft (§4.1) |
| Anzeigenamen gehen unverschlüsselt über das Netz | Alle Gruppendaten sind verschlüsselt (§7.5) |

## 4. Schlüssel und Kryptografie

### 4.1 Geräteschlüssel

Beim ersten Start entstehen zwei unabhängige Ed25519-Schlüssel:

- `identity_key`: signiert Einträge. Sein öffentlicher Teil ist die Mitglieds-ID.
- `network_key`: libp2p-Identität. Er bleibt über Neustarts gleich.

Beide SOLLEN im Schlüsselbund des Betriebssystems liegen (`keyring`). Fehlt dieser, werden sie in einer Datei mit Rechten `0600` gespeichert, und die Einstellungen zeigen einen Hinweis. Der Schlüsselbund gilt für den ganzen Rechner. Mit `--data-dir` liegen die Schlüssel deshalb immer als Dateien (`0600`) in diesem Ordner, sonst hätten zwei Instanzen dieselbe Identität. Bis M4 gibt es nur die Dateien.

Der Kern signiert nur über ein Trait und verlangt nie den privaten Schlüssel selbst:

```rust
trait Signer: Send + Sync {
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError>;
}
```

So kann Android später den Hardware-Keystore verwenden. Der öffentliche Schlüssel ist immer in roher Form mit 32 Bytes anzugeben, nicht in der X.509-Kodierung, die Android liefert.

Passt der gespeicherte Schlüssel nicht zum Profil oder fehlt er, startet die App nur lesend und erklärt das Problem. Sie legt dann keinen neuen Identitätsschlüssel an. Eine neue Identität entsteht erst nach ausdrücklicher Bestätigung und mit dem Hinweis, dass frühere Einträge danach nicht mehr änderbar sind.

Geheimnisse dürfen nie in Logs oder `Debug`-Ausgaben erscheinen.

### 4.2 Gruppenschlüssel

`secret` sind 32 Zufallsbytes aus dem CSPRNG des Betriebssystems.

```
prk         = HKDF-Extract-SHA256(salt = "splitp2p/2", ikm = secret || currency)
group_id    = HKDF-Expand(prk, "group-id",    16)
message_key = HKDF-Expand(prk, "message-key", 32)
rendezvous  = HKDF-Expand(prk, "rendezvous",  16)
dht(tag)    = HKDF-Expand(prk, "dht" || u32be(tag), 32)   // tag = UTC-Tage seit 1970-01-01
```

`currency` sind drei ASCII-Großbuchstaben. Eine manipulierte Währung in der Einladung führt damit zu einer anderen Gruppe statt zu falschen Salden.

### 4.3 Verfahren

| Zweck | Verfahren |
|---|---|
| Signatur | Ed25519, Prüfung mit `verify_strict` |
| Verschlüsselung | XChaCha20-Poly1305, Nonce 24 Zufallsbytes, vorangestellt |
| Hash | SHA-256 |
| Transport | Noise beziehungsweise TLS 1.3 aus libp2p |

### 4.4 Schutzumfang

Geschützt sind Inhalt und Urheberschaft gegenüber Netz, Server und fremden Geräten. **Nicht** geschützt ist Folgendes, und das README MUSS es nennen:

- Wer die Einladung hat, kann alles lesen, auch später. Mitglieder lassen sich nicht ausschließen (§5.8).
- Der Server sieht IP-Adressen, Peer-IDs, Zeiten und Datenmengen und kann Geräte einer Gruppe zuordnen.
- Im öffentlichen DHT stehen Peer-ID, Adressen und ein täglich wechselnder Schlüssel. Fremde Knoten sehen daran, welche Geräte denselben Schlüssel suchen, aber weder Gruppe noch Inhalt. Wer das nicht möchte, schaltet das öffentliche Netz ab.
- Das Rendezvous-Protokoll beantwortet auch Anfragen ohne Namespace. Wer sich mit dem Server verbindet, kann daher alle dort angemeldeten Peers und Namespaces auflisten, aber keine Gruppendaten lesen.
- Datenbank und Anhänge liegen lokal unverschlüsselt.

## 5. Datenmodell

### 5.1 Kodierung

CBOR über `minicbor` mit ganzzahligen Feldschlüsseln (`#[cbor(map)]`). Bytefelder sind CBOR-Bytestrings. `None` wird weggelassen, unbekannte Felder werden beim Lesen ignoriert. Fließkommazahlen sind verboten.

Diese Definitionen sind verbindlich. `test-vectors.json` wurde mit ihnen erzeugt.

```rust
#[derive(Encode, Decode)] #[cbor(map)]
struct Envelope {
    #[cbor(n(0), with = "minicbor::bytes")] author: [u8; 32],
    #[cbor(n(1), with = "minicbor::bytes")] sig: [u8; 64],
    #[cbor(n(2), with = "minicbor::bytes")] payload: Vec<u8>, // RecordPayload
}

#[derive(Encode, Decode)] #[cbor(map)]
struct RecordPayload {
    #[n(0)] v: u8,                                           // immer 2
    #[cbor(n(1), with = "minicbor::bytes")] group: [u8; 16],
    #[n(2)] kind: u16,
    #[cbor(n(3), with = "minicbor::bytes")] id: [u8; 16],
    #[n(4)] rev: u64,                                        // beginnt bei 1
    #[n(5)] updated_at: i64,                                 // Unix-ms, nur Anzeige
    #[n(6)] deleted: bool,
    #[cbor(n(7), with = "minicbor::bytes")] body: Vec<u8>,   // je nach kind
    #[n(8)] created_at: i64,                                 // Unix-ms, bleibt bei Änderungen gleich
}

#[derive(Encode, Decode)]
enum Participant {
    #[n(0)] Member(#[cbor(n(0), with = "minicbor::bytes")] [u8; 32]),
    // Index 1 ist für Teilnehmer ohne App reserviert.
}
```

### 5.2 Signatur

```
sig = Ed25519(identity_key, "splitp2p/record/2\0" || payload)
```

Die Bytes von `payload` MÜSSEN unverändert gespeichert und weitergegeben werden. Neu kodieren ist verboten, weil sonst unbekannte Felder und damit die Signatur verloren gehen. Die Signatur wird vor dem Dekodieren geprüft.

### 5.3 Identität, Revision und Zusammenführen

- Der Schlüssel eines Eintrags ist `(group_id, author, id)`. Ein anderer Autor kann einen Eintrag deshalb nie überschreiben, sondern nur einen eigenen anlegen.
- Bei jeder Änderung setzt der Autor `rev = höchste bekannte Revision dieses Eintrags + 1`. Bekannt sind auch eigene Fassungen, die von anderen Geräten zurückkommen, etwa wenn eine lokal gelöschte Gruppe erneut hinzugefügt wurde. Das ist die Lamport-Regel je Eintrag und gilt ausdrücklich auch für `Member`. Lokal gibt es nur für eigene Einträge eine Änderungsfunktion; fremde liefern `Error::NotAuthor`.
- Die App ändert `kind` eines Eintrags nie. Kommt trotzdem eine Revision mit anderem `kind` an, gilt die normale Gewinnregel. Eine Ablehnung hinge von der Empfangsreihenfolge ab, und Geräte könnten auseinanderlaufen.
- Es gewinnt das größere Paar `(rev, SHA-256(payload))`, Hash bytweise verglichen. Uhrzeiten spielen keine Rolle.
- Eine Lamport-Uhr über alle Autoren ist dafür nicht nötig: Jeder Eintrag, auch Mitglied und Kommentar, hat genau einen Schreiber. Konkurrierende Änderungen verschiedener Personen gibt es nicht. Nur für die Reihenfolge von Kommentaren wird autorübergreifend gezählt (§5.7).
- Gleicher `rev` mit anderem Hash entsteht nur, wenn dieselbe Identität doppelt läuft. Die Regel bleibt eindeutig, das Ereignis wird als Warnung protokolliert.
- Verdrängt eine empfangene Fassung einen eigenen Eintrag mit anderem Inhalt, zeigt die App das an, zum Beispiel „Dein Name wurde durch eine neuere Fassung ersetzt“. Sie schreibt die alte Fassung nicht automatisch neu, sonst könnten sich zwei Geräte mit derselben Identität endlos überschreiben.
- Über welchen Peer ein Eintrag ankommt, ist ohne Bedeutung. Es zählen nur Signatur, Autor und Revision, nie der Absender.
- Gespeichert wird nur die gewinnende Fassung. Die Oberfläche zeigt ab `rev > 1` „bearbeitet“ mit Zeitpunkt.
- Löschen ist eine neue Revision mit `deleted = true` und leerem `body`. Sie bleibt dauerhaft gespeichert. Gelöschte Einträge lassen sich lokal nicht wieder ändern. Kommt trotzdem eine höhere Revision an, gilt die normale Gewinnregel.
- Das Zusammenführen liefert je Eintrag genau eines dieser Ergebnisse: neu, ersetzt, bekannt, veraltet, abgelehnt (§5.6) oder Gruppe voll (§5.6). „Ersetzt“ sagt zusätzlich, ob ein eigener Eintrag mit anderem Inhalt verdrängt wurde.
- Passt der Signaturschlüssel nicht zum gespeicherten Profil, sind eigene Änderungen gesperrt. Lesen und Abgleichen bleiben möglich.

### 5.4 Eintragsarten

| `kind` | Art | ID | Löschbar |
|---|---|---|---|
| 1 | Member | 16 Nullbytes, genau einer pro Autor | nein |
| 2 | Expense | 16 Zufallsbytes | ja |
| 3 | Settlement | 16 Zufallsbytes | ja |
| 4 | Comment | 16 Zufallsbytes | ja |

Einträge mit unbekanntem `kind` werden gespeichert und weitergegeben, aber nicht ausgewertet.

### 5.5 Inhalte

```rust
#[cbor(map)] struct MemberBody {
    #[n(0)] name: String,
}

#[cbor(map)] struct ExpenseBody {
    #[n(0)] title: String,
    #[n(1)] amount: u64,                   // kleinste Einheit der Gruppenwährung
    #[n(2)] payer: Participant,
    #[n(3)] date: i32,                     // Tage seit 1970-01-01, ohne Zeitzone
    #[n(4)] category: u8,
    #[n(5)] split_mode: u8,                // 0 gleich, 1 Beträge, 2 Prozent, 3 Anteile
    #[n(6)] shares: Vec<Share>,
    #[n(7)] original: Option<Original>,
    #[n(8)] attachments: Vec<Attachment>,
    #[n(9)] note: Option<String>,
}

#[cbor(map)] struct Share {
    #[n(0)] who: Participant,
    #[n(1)] amount: u64,                   // maßgeblich für den Saldo
    #[n(2)] input: Option<u32>,            // Basispunkte (Modus 2) oder Anteile (Modus 3)
}

#[cbor(map)] struct Original {
    #[n(0)] amount: u64,                   // kleinste Einheit der Fremdwährung
    #[n(1)] currency: String,
    #[n(2)] rate: String,                  // Gruppenwährung je 1 Fremdwährung, dezimal
}

#[cbor(map)] struct Attachment {
    #[cbor(n(0), with = "minicbor::bytes")] hash: [u8; 32], // SHA-256 der Datei
    #[n(1)] name: String,
    #[n(2)] mime: String,
    #[n(3)] size: u32,
}

#[cbor(map)] struct SettlementBody {
    #[n(0)] from: Participant,
    #[n(1)] to: Participant,
    #[n(2)] amount: u64,
    #[n(3)] date: i32,
    #[n(4)] original: Option<Original>,
    #[n(5)] note: Option<String>,
}

#[cbor(map)] struct CommentBody {
    #[cbor(n(0), with = "minicbor::bytes")] target_author: [u8; 32],
    #[cbor(n(1), with = "minicbor::bytes")] target_id: [u8; 16],
    #[n(2)] text: String,
    #[n(3)] order: u32,                    // Reihenfolge im Verlauf, §5.7
}
```

Kategorien: 0 Sonstiges, 1 Essen und Trinken, 2 Transport, 3 Unterkunft, 4 Aktivitäten, 5 Einkauf, 6 Gesundheit. Unbekannte Werte werden als „Sonstiges“ angezeigt und beim Bearbeiten beibehalten.

### 5.6 Prüfung

Lokale und empfangene Einträge durchlaufen dieselbe Funktion, in dieser Reihenfolge:

1. `payload` höchstens 65.000 Bytes, Envelope dekodierbar mit genau drei Feldern
2. Signatur gültig
3. `v == 2`, `group` passt zur Gruppe, `1 <= rev < 2^63`, `created_at` und `updated_at` zwischen 0 und 253.402.300.799.999
4. ID- und Löschregeln aus §5.4 erfüllt, `body` bei `deleted` leer. Die ID aus 16 Nullbytes ist nur bei `kind = 1` erlaubt, bei jeder anderen Art ungültig, auch bei unbekannten.
5. Inhalt dekodierbar und innerhalb der Grenzen

Die Prüfung hängt nur vom Eintrag selbst und der Gruppe ab, nie von Uhrzeit, Reihenfolge oder anderen Einträgen. Sonst kämen Geräte zu verschiedenen Ergebnissen.

**Reste:** Bytes hinter dem Ende des CBOR-Werts machen Envelope, `payload` und `body` ungültig. Dasselbe gilt für Nachrichten (§6.3) und Einladungen (§10.1).

| Feld | Grenze |
|---|---|
| Beträge | 1 bis 10^12, einzelne `shares` dürfen 0 sein |
| `name` | 1 bis 40 Zeichen |
| `title` | 1 bis 120 Zeichen |
| `note`, `text` | 1 bis 2.000 Zeichen; eine leere Notiz ist `None` |
| `date` | 0 bis 2.932.896 (31.12.9999) |
| `shares` | 1 bis 100, jede Person höchstens einmal, Summe exakt `amount` |
| `split_mode` | 0 bis 3; `input` nur bei 2 und 3, dann bei allen. Summe bei 2 genau 10.000, bei 3 größer 0. Ob `amount` je Anteil zu `input` passt, wird nicht geprüft: Maßgeblich ist `amount`. |
| `order` | 1 bis 1.000.000 |
| `from`, `to` | verschieden |
| `original.currency` | drei Großbuchstaben, ungleich Gruppenwährung |
| `original.rate` | höchstens 20 Zeichen, Form `[0-9]+(\.[0-9]+)?` mit ASCII-Ziffern, größer 0 |
| `attachments` | höchstens 5, jeder `hash` nur einmal, `size` 1 Byte bis 10 MiB, `name` 1 bis 255 Zeichen, MIME-Typ aus §10.4 |

„Zeichen“ sind Unicode-Skalarwerte. Für alle Texte gilt:

- Leerraum am Rand (`char::is_whitespace`) und Steuerzeichen (`char::is_control`) sind ungültig. Einzige Ausnahme ist `\n` innerhalb von `note` und `text`.
- **Vor dem Signieren** bereinigt die App lokale Eingaben: `\r\n` wird zu `\n`, danach wird getrimmt. Dateinamen verlieren zusätzlich Steuerzeichen und werden auf 255 Zeichen gekürzt; bleibt nichts übrig, heißt die Datei „Anhang“.
- **Beim Empfang** wird nie bereinigt, sondern abgelehnt. Signierte Bytes bleiben unverändert.

Verweist ein Eintrag auf unbekannte Mitglieder oder Ziele, wird er **angenommen**, weil der fehlende Eintrag später kommen kann. Bis dahin zeigt die Oberfläche die ersten 8 Hexzeichen des Schlüssels.

Eine Gruppe nimmt höchstens 50.000 Einträge auf. Das ist reiner Schutz vor Überlastung und nicht Teil der Prüfung: Ist die Grenze erreicht, werden neue Einträge nicht mehr aufgenommen, auch keine eigenen. Das ist ein eigenes Ergebnis („Gruppe voll“) und keine Ablehnung: Der Eintrag ist gültig, es fehlt nur der Platz. Änderungen und Löschungen bereits gespeicherter Einträge werden immer angenommen. Die App zeigt eine Warnung, dass der Abgleich unvollständig ist.

Abgelehnte Fassungen werden für die laufende Sitzung gemerkt und nicht erneut angefordert:

- **Für die ganze Gruppe**, wenn die Signatur gültig ist, der Inhalt die Prüfung aber nicht besteht. Gemerkt werden Autor und Hash. So kann niemand Einträge anderer sperren lassen.
- **Nur für den Peer, der sie geliefert hat**, bei Fehlern an Envelope oder Signatur und wenn er eine angekündigte Fassung nicht liefert. Von anderen Peers wird dieselbe Fassung weiter angefordert.

Beide Listen sind auf 10.000 Fassungen begrenzt, die ältesten fallen heraus.

### 5.7 Reihenfolge in der Anzeige

- **Kommentare:** `order` ist eine Lamport-Uhr je kommentiertem Eintrag. Ein neuer Kommentar erhält das größte bekannte `order` dieses Verlaufs plus 1, höchstens 1.000.000. Gelöschte Kommentare haben keinen Inhalt mehr und zählen nicht. Beim Bearbeiten bleibt `order` gleich. Sortiert wird nach `(order, created_at, author, id)`. So steht eine Antwort auch bei falsch gehender Uhr nach dem Kommentar, auf den sie sich bezieht.
- **Ausgaben und Zahlungen:** absteigend nach `(date, created_at, author, id)`. Eine Bearbeitung verschiebt den Eintrag nicht, solange das Datum gleich bleibt.

`created_at` und `order` legt der Autor fest. Sie steuern nur die Anzeige, nie Salden oder das Zusammenführen.

### 5.8 Mitgliedschaft ist einmalig und dauerhaft

Wer die Einladung nutzt, trägt sich ein und bleibt Mitglied. Es gibt keinen Zustand „ausgetreten“ oder „ausgeschlossen“. In einem verteilten System ohne zentrale Instanz ließe sich so etwas nicht verlässlich durchsetzen: Geräte können offline sein, Nachrichten kommen verspätet, und wer den Gruppenschlüssel kennt, behält ihn.

Daraus folgt für die Sonderfälle, jeweils **ohne eigenen Code**:

| Fall | Verhalten |
|---|---|
| Gruppe lokal gelöscht | Nur das eigene Gerät vergisst sie. Für die anderen ändert sich nichts. |
| Dieselbe Einladung danach nochmals genutzt | Für die App ein normaler Beitritt. Weil der Schlüssel derselbe ist, bleibt es dieselbe Person, und der Abgleich bringt die alten Einträge zurück. War in der Gruppe schon eine Fassung des Namens ab `rev = 2` bekannt, gewinnt sie. Bei `rev = 1` entscheidet wie immer der Hash, welcher der beiden Namen gilt, auf allen Geräten gleich. Der Name lässt sich danach ändern. |
| Gerät oder Schlüssel verloren | Beitritt mit neuem Schlüssel, also als neue Person. Alte Einträge bleiben gültig, sind aber nicht mehr änderbar. Den offenen Saldo gleicht eine normale Zahlung zwischen alter und neuer Person aus, die jedes Mitglied erfassen kann. |
| Jemand soll nicht mehr dabei sein | Neue Gruppe anlegen und die übrigen einladen |

## 6. Abgleich

### 6.1 Prinzip

Es gibt bewusst **kein GossipSub**. Gruppen sind klein, jedes Gerät verbindet sich direkt mit allen erreichbaren Geräten. Ein einziges Protokoll deckt Neuigkeiten und Nachholen ab.

1. Nach dem Verbindungsaufbau schicken beide Seiten für jede eigene Gruppe `Hello`.
2. Unterscheiden sich die Prüfsummen, holt jede Seite selbst, was ihr fehlt.
3. Neue lokale Einträge gehen sofort per `PushRecords` an alle verbundenen Gruppengeräte.
4. Was neu angenommen wurde, wird an alle anderen verbundenen Gruppengeräte weitergegeben, außer an den Absender. Neu angenommen heißt „neu“ oder „ersetzt“ (§5.3). Alles andere wird nicht weitergegeben, deshalb endet die Verteilung von selbst.
5. Alle 60 Sekunden wiederholt jede Seite `Hello`. Das heilt verlorene Pushes.
6. Ist die Gruppe voll (§5.6), werden unbekannte Einträge nicht mehr angefordert, Änderungen an bekannten schon.
7. Ein laufender Knoten prüft jede Sekunde ohne Schreibsperre, ob ein anderer Prozess die Datenbank geändert hat. Wenn ja, lädt er neu und schickt sofort `Hello` an alle verbundenen Geräte der betroffenen Gruppen. Den Rest holen sie sich selbst. Wurde eine Gruppe gelöscht, endet ihr Abgleich.

### 6.2 Prüfsumme

SHA-256 über alle Einträge der Gruppe, sortiert nach `(author, id)`, je Eintrag:

```
author (32) || id (16) || rev (u64 big-endian) || SHA-256(payload) (32)
```

### 6.3 Nachrichten

CBOR, Rust-Enums mit den angegebenen Indizes. `envelopes` ist eine Liste von Bytestrings, jeder enthält einen kodierten `Envelope`. So macht ein einzelner fehlerhafter Eintrag nicht die ganze Nachricht unlesbar.

| Index | Anfrage | Antwort |
|---|---|---|
| 0 | `Hello { proof: Option<MemberProof>, digest }` | dieselbe Struktur |
| 1 | `GetSummary { after: Option<(author, id)> }` | `Summary { authors: Vec<(author, Vec<(id, rev, hash8)>)>, more: bool }` |
| 2 | `GetRecords { keys: Vec<(author, Vec<id>)> }` | `Records { envelopes }` |
| 3 | `PushRecords { envelopes }` | `PushAck { accepted, known, rejected }` |
| 4 | `GetBlob { hash, offset }` | `Blob { total, data }` oder Index 5: `NotFound` |

Kodierung, festgelegt durch `messages` in `test-vectors.json`:

- Nachrichten sind `#[cbor(map)]`-Enums: `[index, {0: …, 1: …}]`. Die Felder sind ab 0 in der Reihenfolge der Tabelle nummeriert. `NotFound` ist `[5, {}]`.
- Tupel sind CBOR-Arrays. Schlüssel, IDs, Hashes, `hash8`, Signaturen und `data` sind Bytestrings.
- `accepted`, `known`, `rejected`, `offset` und `total` sind `u32`. Die drei Zahlen in `PushAck` sind Anzahlen und dienen nur Anzeige und Logs.
- Die Antwort muss den Index der Anfrage tragen, bei `GetBlob` ist auch 5 erlaubt. Alles andere gilt als Fehler, die Antwort wird verworfen.
- `Blob.data` hat 1 Byte bis 256 KiB. Liegt `offset` bei oder hinter dem Dateiende, kommt `NotFound`. `total` muss mit `size` aus dem Anhang übereinstimmen, sonst wird der Download abgebrochen.

Regeln:

- `hash8` sind die ersten 8 Bytes von `SHA-256(payload)`. Angefordert wird, wenn `(rev, hash8)` größer ist als lokal.
- `Summary` ist nach `(author, id)` sortiert und enthält höchstens 32 KiB. Bei `more` fragt der Client ab dem letzten Eintrag weiter und holt Fehlendes schon zwischendurch. So geht bei einem Abbruch nur wenig verloren.
- Über Relay-Verbindungen gelten 32 KiB statt 1 MiB je Nachricht mit Einträgen. Ein einzelner größerer Envelope darf allein gesendet werden.
- `Records` und `PushRecords` enthalten höchstens 1 MiB Envelopes. Der Anfragende fordert den Rest erneut an, solange jede Runde etwas Neues bringt.
- `MemberProof { member, sig }` belegt, welches Mitglied hinter einem Peer steht: `sig = Ed25519(identity_key, "splitp2p/peer/2\0" || group_id || eigene Peer-ID-Bytes)`. Er dient nur der Online-Anzeige. Ein ungültiger Beweis beendet die Sitzung für diese Gruppe, ein fehlender ist erlaubt (Dauerknoten, §11.2).

### 6.4 Gruppenbindung

Jede Datenbankfunktion, die Gruppendaten liest oder schreibt, MUSS eine `GroupId` als Pflichtparameter haben. Eine Funktion ohne diesen Parameter darf es nicht geben, mit zwei Ausnahmen:

1. Die Liste der eigenen Gruppen, nur aus der Tabelle `groups`
2. Ab M6 die Frage, ob irgendeine Gruppe eine Datei noch braucht. Sie liefert nur ja oder nein.

`profile`, `settings` und `rates` enthalten keine Gruppendaten und sind nicht betroffen.

## 7. Netzwerk

### 7.1 Transporte und Verhalten

- Transporte: QUIC und TCP mit Noise und Yamux, IPv4 und IPv6, DNS, Circuit Relay v2
- Client: `identify`, `ping`, `mdns`, `kad` (nur Client-Modus), `rendezvous::client`, `relay::client`, `dcutr`, `autonat::v2::client`, `request_response`, `connection_limits`
- Server: `identify`, `ping`, `rendezvous::server`, `relay`, `autonat::v2::server`, `connection_limits`

Diese Kombination wurde mit `libp2p 0.57.1` testweise gebaut. Relay-Reservierung, Rendezvous und eine 1-MiB-Antwort über das Relay liefen lokal erfolgreich. Ein DHT-Client mit den Bootstrap-Adressen lässt sich ebenfalls bauen. mDNS, Hole Punching, echte NATs und das öffentliche IPFS-Netz wurden nicht geprüft.

Der Port wird beim ersten Start zufällig gewählt und gespeichert. Ist er belegt, wird für diese Sitzung ein anderer verwendet.

### 7.2 WLAN

mDNS liefert libp2p-Geräte im lokalen Netz. Die App verbindet sich und schickt `Hello`. Gehört das Gerät zu keiner gemeinsamen Gruppe, wird die Verbindung nach 30 Sekunden geschlossen und 10 Minuten nicht erneut versucht. Alternativ lässt sich eine vollständige Multiaddr mit `/p2p/<PeerId>` eingeben. Eine Adresse ohne Peer-ID wird mit verständlicher Meldung abgelehnt.

### 7.3 Internet

Zwei Wege laufen nebeneinander: das öffentliche Netz und eigene Server. Jeder ist einzeln abschaltbar.

#### Weg A: Öffentliches IPFS-Netz (Standard)

Einstellung „Öffentliches Netz zum Finden nutzen“, anfangs eingeschaltet und beim ersten Start erklärt.

1. Einstieg über die vier Adressen `/dnsaddr/bootstrap.libp2p.io/p2p/…` aus der Python-Version. Die Liste ist in den Einstellungen änderbar. Bootstrap-Knoten sind nur der Einstieg in den DHT, sie leiten keine Gruppendaten weiter.
2. DHT-Protokoll `/ipfs/kad/1.0.0`, ausschließlich im Client-Modus. Das Gerät beantwortet keine DHT-Anfragen Dritter.
3. Relays suchen: Bei Knoten, die während der DHT-Abfragen auftauchen, prüft die App über `identify`, ob sie `/libp2p/circuit/relay/0.2.0/hop` anbieten. Sie versucht höchstens 8 Reservierungen und behält 2. rust-libp2p nimmt der App diese Auswahl nicht ab.
4. Provider-Eintrag veröffentlichen, sobald eine von außen erreichbare Adresse oder Reservierung besteht. Schlüssel ist der Multihash `0x12 0x20 || dht(heute)`. Erneuern nach 12 Stunden, beim Tageswechsel (UTC) und wenn sich die Relays ändern.
5. `get_providers` für heute und gestern: beim Start, dann nach 1, 2 und 5 Minuten, danach alle 10 Minuten. Fehlen Adressen zu einer Peer-ID, folgt `get_closest_peers` für diese ID.
6. Gefundene Peers anwählen, dann DCUtR.

Öffentliche Relays sind knapp begrenzt, üblich sind 128 KiB und 2 Minuten je Verbindung. Über sie laufen deshalb nur Einträge, **keine Anhänge**. Bricht die Verbindung ab, verbindet sich der Client neu und macht beim nächsten Fehlenden weiter, höchstens alle 2 Minuten je Peer. Anhänge brauchen eine Direktverbindung, das WLAN oder einen eigenen Server. Die Oberfläche sagt das bei wartenden Dateien.

Verfügbarkeit und Relay-Angebot liegen nicht in der Hand des Projekts. Fällt Weg A aus, MÜSSEN WLAN, manuelle Adresse und Weg B weiter funktionieren.

#### Weg B: Eigener Server (optional)

1. Verbindung zu jedem für die Gruppe hinterlegten Server
2. Reservierung über `<server>/p2p-circuit`
3. Erst nach `ExternalAddrConfirmed` in Rendezvous anmelden, vorher scheitert `register` mit `NoExternalAddresses`
4. Namespace ist `hex(rendezvous)`, 32 Zeichen
5. Suche sofort, danach alle 60 Sekunden; Anmeldung nach der halben TTL erneuern (Standard-TTL 2 Stunden)
6. Gefundene Peers anwählen, dann DCUtR

Ausgefallene Server werden nach 5 s, 15 s, 60 s und dann alle 5 Minuten erneut versucht. Die App liefert keinen Standardserver mit.

Für beide Wege gilt: Steht eine Direktverbindung, wird die Relay-Verbindung zu diesem Peer geschlossen.

### 7.4 Zustände der Oberfläche

Die Netzwerkschicht meldet je Gruppe: `Offline`, `Searching`, `Connected { direct, relayed }`, dazu je Server erreichbar oder nicht und den Zeitpunkt des letzten vollständigen Abgleichs.

### 7.5 Rahmen und Verschlüsselung

Protokoll `/splitp2p/sync/2` über `request_response` mit eigenem Codec: `u32` Länge big-endian, dann Bytes. Höchstens 4 MiB je Nachricht. Die Länge wird geprüft, bevor Speicher reserviert oder gelesen wird. Verbindungen und gleichzeitige Anfragen je Peer sind begrenzt.

Die Grenzen richten sich danach, ob der Peer schon ein gültiges `Hello` geschickt hat, als Anfrage oder als Antwort:

| Grenze | vorher | danach |
|---|---|---|
| Größe einer Nachricht | 64 KiB | 4 MiB |
| Gleichzeitig angenommene Anfragen je Peer | 4 | 24 je Verbindung |

Als gleichzeitig zählt eine Anfrage vom Beginn des Lesens bis zum Ende der Verarbeitung. Was darüber liegt, wird ohne Antwort geschlossen. Mit der letzten Verbindung zum Peer beginnt die Zählung neu.

Alle empfangenen, noch nicht verarbeiteten Nachrichten zusammen belegen höchstens 64 MiB. Ihr Platz wird vor dem Lesen reserviert. Ist keiner frei, wartet der Stream, bis andere Nachrichten verarbeitet sind oder die 30 Sekunden abgelaufen sind.

Damit ehrliche Geräte nicht an diese Grenzen stoßen, schickt ein Gerät nur `Hello` und höchstens 4 davon gleichzeitig, bis der andere eines davon gültig beantwortet hat. Alles Übrige wartet so lange.

```
nachricht = nonce (24) || XChaCha20-Poly1305(message_key, nonce, cbor, aad)

aad = "splitp2p/msg/2\0"
      || u16be(len(sender))   || sender      // Peer-ID-Bytes
      || u16be(len(receiver)) || receiver
      || richtung                            // 0 Anfrage, 1 Antwort
      || anfrage_nonce                       // nur bei Antworten
```

Der Empfänger probiert die Schlüssel seiner Gruppen durch. Passt keiner, schließt er den Stream ohne Antwort. So verrät niemand, in welchen Gruppen er ist. Anfragen laufen nach 30 Sekunden ab.

### 7.6 Anhänge

- Übertragung über `GetBlob` in Stücken bis 256 KiB, fortsetzbar über `offset`. Bis M6 ist die Antwort immer `NotFound`
- Ein Gerät liefert eine Datei nur, wenn ein nicht gelöschter Eintrag **derselben Gruppe** sie nennt
- Ziel ist erst eine temporäre Datei. Nach geprüfter Größe und geprüftem SHA-256 wird sie atomar umbenannt
- Automatischer Download bei Direktverbindung; über ein eigenes Relay bis 1 MiB, darüber auf Klick; über öffentliche Relays gar nicht
- Höchstens 2 Downloads gleichzeitig. Fehlt die Datei bei einem Peer, wird der nächste gefragt

## 8. Salden

Alles rechnet mit Ganzzahlen. Zwischensummen verwenden `i128`.

```
Ausgabe:  saldo[payer] += amount;   für jeden Anteil: saldo[who] -= share.amount
Zahlung:  saldo[from]  += amount;   saldo[to] -= amount
```

Gelöschte Einträge zählen nicht. Die Summe aller Salden MUSS immer 0 sein. Positiv heißt: bekommt Geld.

### 8.1 Aufteilen

Gleich ist Gewicht 1 für alle, Prozent sind Basispunkte, Anteile die eingegebenen Zahlen. Bei „Beträge“ gibt es keine Rechnung, die Summe muss stimmen.

1. Teilnehmer nach Schlüsselbytes sortieren, Index `i`, Anzahl `n`
2. `anteil[i] = floor(amount * gewicht[i] / summe)`, Rest merken
3. `start = u64be(id[0..8]) mod n`
4. Übrige Einheiten einzeln verteilen: größter Rest zuerst, bei Gleichstand kleinstes `(i - start) mod n`

Dadurch zahlt nicht immer dieselbe Person den zusätzlichen Cent. Prozente müssen in der Oberfläche genau 100 % ergeben.

### 8.2 Ausgleichsvorschläge

Wiederholt den größten Schuldner mit dem größten Gläubiger verrechnen, bei Gleichstand entscheidet der kleinere Schlüssel. Das ergibt höchstens `n - 1` Zahlungen, garantiert aber nicht das Minimum; die Oberfläche behauptet nichts anderes. Vorschläge werden nicht gespeichert. „Bezahlt“ öffnet eine vorausgefüllte Zahlung.

### 8.3 Währungen

- Nachkommastellen kommen aus einer festen Tabelle nach ISO 4217 (Liste der Pflegestelle SIX vom 17.09.2026), einen Standardwert gibt es nicht. 0 Stellen haben BIF, CLP, DJF, GNF, ISK, JPY, KMF, KRW, PYG, RWF, UGX, UYI, VND, VUV, XAF, XOF und XPF, 3 Stellen BHD, IQD, JOD, KWD, LYD, OMR und TND, 4 Stellen CLF und UYW, alle übrigen 2. Codes ohne Stellenzahl (Edelmetalle, Sonderziehungsrechte, Testcodes) fehlen.
- **Die Stellenzahl einer Währung DARF sich nie nachträglich ändern, und kein Code wird entfernt**, auch wenn ISO das tut. Beträge sind Ganzzahlen in der kleinsten Einheit ohne eigene Angabe der Stellen. Eine andere Stellenzahl würde alle gespeicherten Beträge umdeuten, und Geräte mit verschiedenen Versionen zeigten verschiedene Werte. Neue Codes dürfen dazukommen.
- Gruppen lassen sich nur mit Codes aus der Tabelle anlegen. Nennt eine Einladung einen unbekannten Code, tritt die App nicht bei und rät, sie zu aktualisieren. Die Einladung selbst ist gültig. `original.currency` darf beim Empfang jeder Code aus drei Großbuchstaben sein (§5.6), sonst hinge die Prüfung von der Version ab.
- Eingaben werden als Text in Ganzzahlen übersetzt, nie über `f64`. Komma und Punkt sind Dezimaltrenner, Tausendertrenner werden abgelehnt.
- Umrechnung mit `rust_decimal`, kaufmännisch gerundet. Der umgerechnete Betrag bleibt editierbar.
- Der Kurs wird mit der Ausgabe gespeichert und später nie neu berechnet.
- Kurse kommen über ein Trait `RateProvider`, zunächst `open.er-api.com`, höchstens alle 12 Stunden. Vor Meilenstein 7 sind dessen Nutzungsbedingungen zu prüfen. Fehlt ein Kurs, MUSS er von Hand eingegeben werden; den Betrag ungeprüft zu übernehmen ist nicht erlaubt.

## 9. Speicherung

SQLite über `rusqlite` (gebündelt), WAL, `foreign_keys = ON`, Schemaversion in `user_version`.

```sql
CREATE TABLE profile (                         -- genau eine Zeile, nur lokal
  id INTEGER PRIMARY KEY CHECK (id = 0),
  public_key BLOB NOT NULL, name TEXT NOT NULL
) STRICT;

CREATE TABLE groups (                          -- nur lokal, aus der Einladung
  group_id BLOB PRIMARY KEY, secret BLOB NOT NULL, currency TEXT NOT NULL,
  name TEXT NOT NULL, servers TEXT NOT NULL, created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE group_members (                   -- abgeleitet aus records, kind = 1
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  public_key BLOB NOT NULL, name TEXT NOT NULL,
  joined_at INTEGER NOT NULL,  -- created_at des Eintrags
  PRIMARY KEY (group_id, public_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE records (                         -- alle signierten Einträge im Original
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  author BLOB NOT NULL, id BLOB NOT NULL,
  kind INTEGER NOT NULL, rev INTEGER NOT NULL, deleted INTEGER NOT NULL,
  row_hash BLOB NOT NULL,      -- SHA-256(author || id || sig || payload)
  payload BLOB NOT NULL, sig BLOB NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (group_id, author, id)
) STRICT, WITHOUT ROWID;

CREATE TABLE blobs (
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  hash BLOB NOT NULL, state INTEGER NOT NULL,  -- 0 fehlt, 1 vorhanden, 2 lokal gelöscht
  PRIMARY KEY (group_id, hash)
) STRICT, WITHOUT ROWID;

CREATE TABLE rates (
  base TEXT NOT NULL, quote TEXT NOT NULL, rate TEXT NOT NULL,
  fetched_at INTEGER NOT NULL, PRIMARY KEY (base, quote)
) STRICT;

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
```

- `records` ist die einzige Quelle für synchronisierte Daten. `group_members` wird in derselben Transaktion fortgeschrieben und nie direkt geändert. Es lässt sich jederzeit aus `records` neu aufbauen; ein Test vergleicht beides.
- Ausgaben, Zahlungen und Kommentare haben keine eigenen Tabellen. Ihr Stand wird beim Öffnen aus `records` in den Speicher geladen und danach fortgeschrieben.
- Vergleichen und Schreiben eines Eintrags passieren in einer Transaktion. Der Stand im Speicher ändert sich erst nach erfolgreichem Commit. Hat ein anderer Prozess dieselbe Datenbank geändert, wird der Stand vor dem Vergleichen neu geladen.
- Beim Laden wird die Signatur nicht erneut geprüft, denn das geschah schon beim Empfang. Alles andere aus §5.6 wird geprüft, dazu `row_hash` und die übrigen Spalten gegen den Inhalt. `row_hash` erkennt auch Schäden an `author` und `sig`, die nicht im `payload` stehen. `SHA-256(payload)` wird beim Laden neu berechnet und nicht gespeichert. Ein beschädigter Eintrag verhindert das Öffnen der Gruppe nicht: Er wird protokolliert, zählt weder in Salden noch in der Prüfsumme und darf durch jede gültige Fassung ersetzt werden. So holt der Abgleich ihn zurück.
- Ist `user_version` neuer als die App, wird die Datenbank weder geöffnet noch verändert.
- Die Datenbank enthält Gruppengeheimnisse. Unter Unix hat sie die Rechte `0600`, ebenso die WAL- und die SHM-Datei.
- `secure_delete` ist eingeschaltet, und nach dem Löschen einer Gruppe wird das WAL geleert. Auf SSDs und Dateisystemen mit Kopien (Snapshots, Copy-on-Write) garantiert das kein endgültiges Löschen.
- Dateien liegen als `blobs/<hash>` im Datenverzeichnis und werden erst gelöscht, wenn keine Gruppe sie mehr braucht.
- Der Datenordner ist der übliche Ort des Systems, ermittelt mit der nativen Strategie von `etcetera`. `--data-dir` überschreibt ihn; damit laufen auch zwei Instanzen auf einem Rechner. (`directories` scheidet aus, weil es mit `option-ext` eine Abhängigkeit unter MPL-2.0 mitbringt.)

  | System | Datenordner |
  |---|---|
  | Linux | `$XDG_DATA_HOME/splitp2p`, ohne diese Variable `~/.local/share/splitp2p` |
  | macOS | `~/Library/Application Support/splitp2p` |
  | Windows | `%APPDATA%\splitp2p`, üblicherweise `C:\Users\<Name>\AppData\Roaming\splitp2p` |

- Beim Anlegen oder Beitreten entstehen `groups` und der eigene Mitgliedseintrag in einer Transaktion. Als Name dient der aus `profile`, er lässt sich je Gruppe ändern.
- Wird der Profilname geändert, fragt die App, in welchen Gruppen er übernommen werden soll. Jede davon erhält eine neue Revision des Mitgliedseintrags.
- Das Löschen einer Gruppe entfernt lokal alles, was zu ihr gehört, auch nicht mehr benötigte Dateien. Die anderen erfahren davon nichts, für sie bleibt die Person Mitglied. Das steht auch im Bestätigungsdialog.
- Der Gruppenname ist nur lokal. Die Einladung liefert den Vorschlag.

## 10. Funktionen

### 10.1 Einladung

```
splitp2p://join/<base64url ohne Padding( cbor || SHA-256(cbor)[0..4] )>
```

```rust
#[cbor(map)] struct Invite {
    #[cbor(n(0), with = "minicbor::bytes")] secret: [u8; 32],
    #[n(1)] currency: String,
    #[n(2)] name: String,
    #[n(3)] servers: Vec<String>,   // höchstens 4 Multiaddrs mit /p2p/
}
```

Regeln, alle im Kern geprüft:

- Die Zeichenkette wird am Rand getrimmt und ist höchstens 2.900 Zeichen lang, damit sie in einen QR-Code passt
- base64url streng: Padding und fremde Zeichen sind ungültig, die 4 Prüfbytes müssen stimmen
- `currency` drei ASCII-Großbuchstaben, `name` 1 bis 60 Zeichen mit den Textregeln aus §5.6
- `servers` höchstens 4, je höchstens 255 ASCII-Zeichen, beginnend mit `/` und mit `/p2p/`. Ob die Adresse eine gültige Multiaddr ist, prüft erst `splitp2p-net`; eine ungültige wird mit Hinweis übersprungen und verhindert den Beitritt nicht.

Anzeige als QR-Code und kopierbarer Text, Beitritt per Text oder Bilddatei. Vor dem Beitritt zeigt die App Name, Währung und Server. Neben der Einladung steht: „Wer diesen Code hat, kann alle Ausgaben der Gruppe lesen.“ Ist die Gruppe schon vorhanden, wird sie geöffnet und nicht doppelt angelegt.

### 10.2 Oberfläche

- **Erster Start:** Name eingeben, dann Gruppe anlegen oder beitreten
- **Links:** Gruppen, Mitglieder mit Online-Anzeige, eigener Saldo, Ausgleichsvorschläge
- **Mitte:** Ausgaben und Zahlungen nach Datum, Suche, Filter nach Kategorie und Person
- **Detailansicht:** Zahler, Erfasser, Aufteilung, Anhänge, Kommentare, „bearbeitet“
- **Ausgabe erfassen:** Titel, Betrag, Währung, Datum, Kategorie, Zahler, Aufteilung in vier Modi mit laufender Summe, Anhänge, Notiz
- **Zahlung erfassen, Einladung, Verbindung, Einstellungen, Export, Diagramme**

Regeln:

- Bei fremden Einträgen fehlen „Bearbeiten“ und „Löschen“. Stattdessen steht dort „Erfasst von Alice, nur Alice kann das ändern“ und die Kommentarfunktion.
- Erfasser und Zahler werden getrennt angezeigt, wenn sie verschieden sind.
- Personen werden intern immer über Schlüssel ausgewählt, nie über den Namen. Bei gleichen Namen erscheint zusätzlich ein kurzes Schlüsselstück.
- Bei neuen Ausgaben sind die Beteiligten der letzten selbst erfassten Ausgabe vorausgewählt, beim ersten Mal alle. So stören Mitglieder nicht, die nicht mehr mitmachen.
- „Heute“ als vorgeschlagenes Datum richtet sich nach der Zeitzone des Geräts, nicht nach UTC. Ebenso angezeigte Zeitpunkte.
- Alle Texte liegen in einem Modul, zunächst auf Deutsch. Fehlermeldungen nennen, was zu tun ist.
- Datenbank und Netzwerk dürfen den UI-Thread nie blockieren.

### 10.3 Export und Diagramme

- CSV in UTF-8 mit getrennten Dateien für Ausgaben, Aufteilungen und Zahlungen. Texte, die mit `=`, `+`, `-` oder `@` beginnen, erhalten ein vorangestelltes `'`.
- PDF mit Zusammenfassung, Salden und Liste
- Diagramme: Ausgaben je Kategorie, Saldo je Person, Verlauf

### 10.4 Dateien

Erlaubt sind JPEG, PNG, WebP und PDF, geprüft am Inhalt statt an der Endung. Bilder werden beim Hinzufügen nach EXIF gedreht, auf höchstens 2.000 Pixel Kantenlänge verkleinert und neu kodiert. Damit verschwinden auch Standortdaten. Dateinamen werden nur angezeigt und nie als Pfad verwendet.

## 11. Programme

### 11.1 Workspace

| Crate | Aufgabe | Darf abhängen von |
|---|---|---|
| `splitp2p-core` | Formate, Kryptografie, Prüfung, Salden, Speicher | keinem anderen Crate des Projekts, kein libp2p, kein tokio |
| `splitp2p-net` | libp2p, Abgleich, Dateien | core |
| `splitp2p-engine` | Fassade aus Befehlen, Ereignissen und Snapshots | core, net |
| `splitp2p-app` | egui-Oberfläche | engine |
| `splitp2p-cli` | Test- und Dauerknoten-Programm | engine |
| `splitp2p-server` | Relay und Rendezvous | nur libp2p |

`engine` gibt nur eigene, einfache Typen nach außen, ohne Lebenszeiten, Generics oder libp2p-Typen. So lässt sie sich später mit UniFFI für Kotlin anbinden.

Geprüfter Stand am 24.12.2026: `libp2p 0.57`, `minicbor 2`, `ed25519-dalek 3`, `chacha20poly1305 0.11`, `hkdf 0.13`, `sha2 0.11`. Weitere aktuelle Versionen: `eframe 0.38`, `rusqlite 0.44`, `keyring 4`, `qrcode 0.15`, `rqrr 0.11`, `uniffi 0.33`. Edition 2024, Mindestversion Rust 1.95 wegen eframe.

### 11.2 CLI und Dauerknoten

Die CLI kann Gruppen anlegen und beitreten, Ausgaben und Zahlungen erfassen, Einträge und Salden ausgeben (`--json`) und mit `serve` dauerhaft laufen. `serve --observer` speichert und verteilt Einträge, ohne selbst Mitglied zu sein. Läuft er auf einem Raspberry Pi, erreichen Änderungen auch Geräte, die nie gleichzeitig online sind. Er besitzt das Gruppengeheimnis und gehört deshalb nur auf ein vertrauenswürdiges Gerät.

- Ein Datenordner gehört entweder einem Mitglied oder einem Beobachter. Mit Profil wird `--observer` abgelehnt, und in einem Ordner mit Beobachter-Gruppen lässt sich kein Profil anlegen. Beobachter treten ohne Profil und ohne Mitgliedseintrag bei.
- Einladungen liest die CLI von der Standardeingabe, nie als Argument. Sonst stünde das Gruppengeheimnis in der Prozessliste und im Verlauf der Shell.
- Die übrigen Befehle dürfen laufen, während `serve` auf demselben Ordner läuft. Ein zweites `serve` auf demselben Ordner wird abgelehnt.

### 11.3 Server

Optional, für zuverlässigere Verbindungen und Anhänge über Relay.

- Konfiguration über Datei und Umgebungsvariablen: Port, öffentliche Adressen, Schlüsseldatei, Grenzen
- Der Schlüssel ist dauerhaft, beim Start wird die vollständige Multiaddr ausgegeben
- Auslieferung als einzelnes Binary mit systemd-Unit und Dockerfile, TCP und UDP auf demselben Port
- Keine Protokollierung von IP-Adressen auf normaler Logstufe

Die Relay-Grenzen MÜSSEN gesetzt werden, denn die Vorgaben von libp2p (128 KiB und 2 Minuten je Verbindung) reichen nicht:

| Grenze | Vorgabe |
|---|---|
| `max_circuit_bytes` | 64 MiB |
| `max_circuit_duration` | 1 Stunde |
| `max_circuits` | 256 |
| `max_circuits_per_peer` | 32 |
| `max_reservations` | 512 |

Bricht eine Relay-Verbindung an der Grenze ab, verbindet sich der Client neu und setzt Downloads fort.

## 12. Qualität

- `unsafe_code = "forbid"` im gesamten Workspace
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` und `cargo deny check` laufen in der CI auf Linux und Windows. macOS läuft als eigener Workflow einmal pro Woche und von Hand, ohne Pull Requests zu blockieren, weil GitHub zu wenige Runner frei hat. Vor den macOS-Paketen in M7 MUSS er grün sein
- Kein `unwrap` oder `expect` auf Daten aus Netz, Datei oder Eingabe
- `thiserror` in Bibliotheken, `tracing` für Logs
- Eigenschaftstests (`proptest`): Salden ergeben 0, Aufteilung ergibt den Betrag, Zusammenführen ist unabhängig von Reihenfolge und Wiederholung
- Netzwerktests warten auf Ereignisse mit Zeitlimit, nie mit festen Pausen. Sie verbinden sich über feste Adressen. mDNS prüft ein mit `#[ignore]` markierter Test, der nur lokal läuft
- Fuzzing mit `cargo-fuzz` für Envelope, Einladung und Nachrichten, ab M3 als eigenes Verzeichnis außerhalb des Workspace, da es Nightly braucht
- GitHub Actions von Drittanbietern sind auf einen Commit-Hash festgelegt, der `GITHUB_TOKEN` hat nur Leserechte

## 13. Meilensteine

Jeder Meilenstein endet lauffähig und mit grüner CI. Der nächste beginnt erst, wenn alle Punkte erfüllt sind.

**M1: Format und Salden** (`core`)
- [x] Alle Werte aus `test-vectors.json` werden exakt erzeugt und gelesen
- [x] Jede Grenze aus §5.6 hat einen Test für gerade noch gültig und gerade ungültig
- [x] Ausgleichsvorschläge (§8.2): höchstens `n - 1` Zahlungen, danach sind alle Salden 0, Gleichstand ist eindeutig entschieden
- [x] Beliebige Bytes als Envelope, Einladung oder Nachricht führen zu einem Fehler, nie zum Absturz
- [x] Alice erfasst 10,00 EUR, die Bob gezahlt hat: Das Guthaben hat Bob

**M2: Speicher und Zusammenführen** (`core`)
- [x] Zufällige Reihenfolge und Dopplung ergeben immer dieselbe Prüfsumme
- [x] Mallory legt einen Eintrag mit Alices ID an: Alices Eintrag bleibt unverändert
- [x] Unbekannte `kind`-Werte und Felder überstehen Speichern und Weitergabe bytegleich
- [x] Gruppe lokal löschen und mit derselben Einladung neu hinzufügen: Nach dem Abgleich sind Einträge und Salden wie vorher. Kennt die Gruppe den eigenen `Member` mit `rev = 5`, erhält die nächste Namensänderung `rev = 6` und gewinnt überall.
- [x] Bobs `Member`-Fassungen 1 bis 3 treffen über verschiedene Peers, vertauscht und mehrfach ein: Es gilt immer Fassung 3. Eine von Mallory veränderte Fassung wird abgelehnt.
- [x] Alice ist in zwei Gruppen mit verschiedenen Namen: Umbenennen in der einen ändert die andere nicht
- [x] `group_members`, neu aufgebaut aus `records`, ist identisch mit dem fortgeschriebenen Stand
- [x] Nach dem Löschen einer Gruppe bleibt in keiner Tabelle etwas von ihr zurück, andere Gruppen sind unverändert

**M3: Abgleich im WLAN** (`net`, `engine`, `cli`)
- [x] Zwei Prozesse mit getrenntem `--data-dir` gleichen Anlegen, Ändern und Löschen ab
- [x] 20.000 Einträge werden vollständig nachgeholt
- [x] A und C sind nie verbunden, B vermittelt: Alle drei erhalten denselben Stand
- [x] Ein Gerät in Gruppe X und Y gibt an ein reines Y-Gerät nichts aus X weiter
- [x] Jedes Fuzzing-Ziel aus §12 lief mindestens 10 Minuten ohne Absturz
- [x] Fremder Schlüssel, manipulierte und zu große Nachrichten ändern nichts und führen nicht zum Absturz
- [x] Zwei Geräte im selben WLAN finden sich über mDNS (von Hand geprüft)

**M4: Oberfläche** (`app`)
- [ ] Anlegen, Einladen, Beitreten, Erfassen, Ändern, Löschen, Kommentieren und Ausgleichen funktionieren zwischen zwei Geräten
- [ ] 5.000 Einträge lassen sich flüssig scrollen und filtern

**M5a: Öffentliches Netz** (`net`)
- [ ] Zuerst ein Wegwerf-Prototyp: Zwei Geräte hinter verschiedenen NATs finden sich über den DHT, jeweils 10 Versuche mit Heimnetz und Mobilfunk. Gemessen werden Dauer bis zum Fund, gefundene Relays und Direktverbindungen.
- [ ] Ergebnis in `docs/m5-messung.md` festhalten und mit dem Projektinhaber besprechen, **bevor** die endgültige Umsetzung beginnt. Klappen weniger als 8 von 10 Versuchen innerhalb von 2 Minuten, wird M5b vorgezogen.
- [ ] Automatisierter Test mit eigenem lokalem DHT, ohne Zugriff auf das öffentliche Netz
- [ ] Bei einem Relay mit 128 KiB Grenze kommen 5.000 Einträge über mehrere Verbindungen vollständig an

**M5b: Eigener Server** (`server`, `net`)
- [ ] Zwei Clients ohne direkte Erreichbarkeit gleichen über das Relay ab (automatisierter Test)
- [ ] Ein Neustart des Servers wird ohne Zutun überstanden

**M6: Anhänge**
- [ ] 10 MiB über ein eigenes Relay, einmal unterbrochen, kommen mit richtigem Hash an
- [ ] Eine Datei aus Gruppe X ist über Gruppe Y nicht abrufbar
- [ ] Ein Foto mit GPS-Daten enthält nach dem Hinzufügen keine mehr

**M7: Abrunden**
- [ ] Fremdwährungen, CSV, PDF, Diagramme
- [ ] Installierbare Pakete für Linux und Windows, macOS als unsigniertes Archiv
- [ ] README mit dem Schutzumfang aus §4.4 und einer Anleitung für den Server

**M8, optional: Android** mit UniFFI und Kotlin. Die Identität darf im Hardware-Keystore liegen, da kein Export vorgesehen ist.

## 14. Änderungen an dieser Spezifikation

Formate aus §4 bis §7 dürfen nur zusammen mit dieser Datei und `test-vectors.json` geändert werden. Neue optionale Felder und neue `kind`-Werte sind kompatibel. Alles andere erfordert eine neue Hauptversion mit neuem Protokollnamen und neuem HKDF-Salt.
