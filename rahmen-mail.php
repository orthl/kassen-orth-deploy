<?php
declare(strict_types=1);
/* =====================================================================
   Rahmen-Bausteine: gemeinsamer Mailversand aller Geschäftsfelder (RAHMEN.md §14)
   - Spam-Schutz ohne Captcha: Honeypot, Rechennachweis aus dem Browser (mit Zeitfalle < 3 s), Höchstzahl je IP und Stunde,
     auffällige Inhalte werden nur markiert („[Spam?]“, ohne Bestätigungsmail), nie verworfen
   - immer zwei Mails als multipart/alternative (Text + HTML):
       1) an Lucas (Kontaktadresse), Reply-To = Kunde
       2) Bestätigung an den Kunden, Reply-To = Kontaktadresse
   - From = Adresse der eigenen Domain (SPF/DKIM), Anzeigename „<Geschäftsfeld> | Lucas Orth“
   Konfiguration je Seite: kontakt-config.php (erzeugt verteilen.sh aus src/rahmen-seite.json).
   Nur im Paket ~/sites-work/rahmen-bausteine ändern, dann verteilen.sh.
   ===================================================================== */

function rahmen_cfg(): array {
    static $cfg = null;
    if ($cfg === null) $cfg = require __DIR__ . '/kontakt-config.php';
    return $cfg;
}

function rahmen_als_json(): bool {
    return str_contains((string)($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json');
}

/* Antwort: fetch bekommt JSON, ohne JS Weiterleitung (303) auf /danke/ bzw. die Fehlerseite */
function rahmen_antwort(bool $ok, string $fehlerZiel, string $grund = ''): void {
    if (rahmen_als_json()) {
        http_response_code($ok ? 200 : 400);
        header('Content-Type: application/json; charset=UTF-8');
        echo json_encode(['ok' => $ok, 'fehler' => $grund]);
        exit;
    }
    header('Location: ' . ($ok ? rahmen_cfg()['danke'] : $fehlerZiel), true, 303);
    exit;
}

function rahmen_clean(string $v): string {
    return trim(str_replace(["\r", "\n", "%0a", "%0d", "%0A", "%0D"], ' ', $v));
}
function rahmen_h(string $v): string {
    return htmlspecialchars($v, ENT_QUOTES, 'UTF-8');
}
function rahmen_enc(string $s): string {
    return '=?UTF-8?B?' . base64_encode($s) . '?=';
}
function rahmen_adresse(string $name, string $mail): string {
    return rahmen_enc(rahmen_clean($name)) . ' <' . rahmen_clean($mail) . '>';
}

/* Spam-Schutz. Der Honeypot täuscht Erfolg vor (nichts wird gesendet), alles andere meldet einen Fehler mit Telefonnummer. */
function rahmen_ip_datei(): string {
    return sys_get_temp_dir() . '/rahmen-' . rahmen_cfg()['domain'] . '-' . hash('sha256', (string)($_SERVER['REMOTE_ADDR'] ?? '')) . '.txt';
}
function rahmen_ip_zeiten(): array {
    return array_values(array_filter(array_map('intval', @file(rahmen_ip_datei(), FILE_IGNORE_NEW_LINES) ?: []), fn($t) => $t > time() - 3600));
}
function rahmen_spamschutz(string $fehlerZiel): void {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') rahmen_antwort(false, $fehlerZiel, 'methode');
    if (trim((string)($_POST['website'] ?? '')) !== '') rahmen_antwort(true, $fehlerZiel);
    if (count(rahmen_ip_zeiten()) >= (int)rahmen_cfg()['max_pro_stunde']) rahmen_antwort(false, $fehlerZiel, 'limit');
}
/* Rechennachweis (rahmen.js): sha256("domain|ts|dauer|email|n") beginnt mit 11 Nullbits. Bots, die ohne Browser direkt posten, haben ihn nicht.
   ts = Absendezeit laut Browser (±1 Tag, Uhren gehen falsch), dauer = ms seit dem Laden der Seite. Jeder Nachweis gilt einmal. */
function rahmen_nachweis_ok(string $email): bool {
    [$ts, $dauer, $n] = array_map(fn($k) => is_string($_POST[$k] ?? null) ? $_POST[$k] : '', ['ts', 'dauer', 'nachweis']);
    if (!ctype_digit($ts) || !ctype_digit($dauer) || !ctype_digit($n) || strlen($ts . $dauer . $n) > 60) return false;
    if ((int)$dauer < 3000 || abs(time() - intdiv((int)$ts, 1000)) > 86400) return false;
    $h = hash('sha256', rahmen_cfg()['domain'] . "|$ts|$dauer|$email|$n");
    if (hexdec(substr($h, 0, 4)) >> 5 !== 0) return false;
    $fp = @fopen(sys_get_temp_dir() . '/rahmen-' . rahmen_cfg()['domain'] . '-nachweise.txt', 'c+');
    if (!$fp) return true; // ohne Ablage lieber annehmen als Kunden verlieren
    flock($fp, LOCK_EX);
    $alt = array_filter(explode("\n", (string)stream_get_contents($fp)), fn($z) => (int)$z > time() - 172800);
    $neu = !preg_grep('/ ' . $h . '$/', $alt);
    if ($neu) $alt[] = time() . ' ' . $h;
    rewind($fp); ftruncate($fp, 0); fwrite($fp, implode("\n", $alt)); fclose($fp);
    return $neu;
}

/* Typische Spam-Merkmale: Link im Namen, HTML-/BBCode-Links, mehr als 2 Links, überwiegend nicht-lateinische Schrift */
function rahmen_verdacht(string $name, string $nachricht): bool {
    return preg_match('~https?:|www\.~i', $name)
        || preg_match('~<a\s|\[url|\[link~i', $nachricht)
        || preg_match_all('~https?://|www\.~i', $nachricht) > 2
        || preg_match_all('/[\p{Cyrillic}\p{Han}\p{Arabic}\p{Thai}\p{Hangul}]/u', $nachricht) > 0.3 * mb_strlen($nachricht);
}

function rahmen_ip_merken(): void {
    $z = rahmen_ip_zeiten();
    $z[] = time();
    @file_put_contents(rahmen_ip_datei(), implode("\n", $z), LOCK_EX);
}

/* ---------- Mailvorlage: Tabellen-Layout, Inline-Styles, Systemschrift, Akzent nur für Name und Linie ---------- */
function rahmen_mail_html(string $titel, string $inhalt): string {
    $c = rahmen_cfg();
    $a = rahmen_h($c['farbe']);
    $f = 'font-family:Arial,Helvetica,sans-serif;';
    return '<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . rahmen_h($titel) . '</title></head>'
        . '<body style="margin:0;padding:0;background:#f4f4f2;">'
        . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f4f4f2;"><tr><td align="center" style="padding:24px 12px;">'
        . '<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:600px;background:#ffffff;border:1px solid #e2e1dc;' . $f . 'color:#1b1b19;">'
        . '<tr><td style="padding:22px 28px 18px;border-bottom:3px solid ' . $a . ';' . $f . 'font-size:18px;font-weight:bold;color:' . $a . ';">' . rahmen_h($c['feld']) . '</td></tr>'
        . '<tr><td style="padding:26px 28px 8px;' . $f . 'font-size:15px;line-height:1.6;color:#1b1b19;">' . $inhalt . '</td></tr>'
        . '<tr><td style="padding:18px 28px 24px;border-top:1px solid #e2e1dc;' . $f . 'font-size:13px;line-height:1.6;color:#55544e;">'
        . '<strong style="color:#1b1b19;">' . rahmen_h($c['person']) . ' · ' . rahmen_h($c['feld']) . '</strong><br>'
        . rahmen_h($c['strasse']) . ', ' . rahmen_h($c['plz']) . ' ' . rahmen_h($c['ort']) . '<br>'
        . 'Telefon <a href="' . rahmen_h($c['tel_href']) . '" style="color:#1b1b19;">' . rahmen_h($c['telefon']) . '</a> · '
        . '<a href="' . rahmen_h($c['whatsapp']) . '" style="color:#1b1b19;">WhatsApp</a> · '
        . '<a href="mailto:' . rahmen_h($c['kontakt']) . '" style="color:#1b1b19;">' . rahmen_h($c['kontakt']) . '</a><br>'
        . '<a href="https://' . rahmen_h($c['domain']) . '/" style="color:#1b1b19;">' . rahmen_h($c['domain']) . '</a>'
        . '</td></tr></table></td></tr></table></body></html>';
}

/* Angaben: Liste aus [Bezeichnung, Wert]; Bezeichnung null = Zwischenüberschrift (z. B. Schritte der Datenschutzabfrage) */
function rahmen_tabelle(array $angaben): string {
    $z = '';
    foreach ($angaben as [$k, $v]) {
        if ($k === null) {
            $z .= '<tr><td colspan="2" style="padding:18px 0 6px;font-size:13px;font-weight:bold;text-transform:uppercase;letter-spacing:.5px;color:#55544e;border-bottom:1px solid #e2e1dc;">' . rahmen_h($v) . '</td></tr>';
            continue;
        }
        $w = nl2br(rahmen_h($v));
        if ($k === 'Telefon') $w = '<a href="tel:' . rahmen_h(preg_replace('/[^\d+]/', '', $v)) . '" style="color:#1b1b19;">' . $w . '</a>';
        if ($k === 'E-Mail') $w = '<a href="mailto:' . rahmen_h($v) . '" style="color:#1b1b19;">' . $w . '</a>';
        elseif (preg_match('~^https?://[^\s<>"]+$~i', $v)) $w = '<a href="' . rahmen_h($v) . '" style="color:#1b1b19;">' . $w . '</a>';
        $z .= '<tr><td width="150" valign="top" style="width:150px;padding:8px 12px 8px 0;color:#55544e;font-size:14px;vertical-align:top;border-bottom:1px solid #efeee9;">' . rahmen_h($k) . '</td>'
            . '<td valign="top" style="padding:8px 0;color:#1b1b19;font-size:15px;vertical-align:top;border-bottom:1px solid #efeee9;">' . $w . '</td></tr>';
    }
    return '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 20px;">' . $z . '</table>';
}
function rahmen_text_tabelle(array $angaben): string {
    $t = '';
    foreach ($angaben as [$k, $v]) {
        if ($k === null) { $t .= "\n=== $v ===\n"; continue; }
        $t .= str_contains($v, "\n") ? "$k:\n$v\n" : str_pad($k . ':', 16) . $v . "\n";
    }
    return $t;
}

function rahmen_senden(string $an, string $betreff, string $text, string $html, string $replyTo): bool {
    $c = rahmen_cfg();
    $grenze = 'rahmen-' . bin2hex(random_bytes(8));
    $kopf = [
        'From: ' . rahmen_adresse($c['feld'] . ' | Lucas Orth', $c['absender']),
        'Reply-To: ' . $replyTo,
        'MIME-Version: 1.0',
        'Content-Type: multipart/alternative; boundary="' . $grenze . '"',
        'X-Mailer: rahmen-bausteine',
    ];
    $body = "--$grenze\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode(str_replace("\n", "\r\n", $text)))
          . "--$grenze\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($html))
          . "--$grenze--\r\n";
    return @mail($an, rahmen_enc($betreff), $body, implode("\r\n", $kopf), '-f' . $c['absender']);
}

/* Beide Mails. $art z. B. „Anfrage“ oder „Datenschutzabfrage“. Gibt true zurück, wenn die Mail an Lucas rausging. */
function rahmen_zwei_mails(string $name, string $email, array $angaben, string $art = 'Anfrage', string $seite = '', bool $verdacht = false): bool {
    $c = rahmen_cfg();
    $zeit = (new DateTime('now', new DateTimeZone('Europe/Berlin')))->format('d.m.Y, H:i') . ' Uhr';
    $tabelle = rahmen_tabelle($angaben);
    $text = rahmen_text_tabelle($angaben);
    $herkunft = $c['domain'] . ($seite !== '' ? $seite : '');

    // 1) an Lucas: Antworten geht direkt an den Kunden
    $b1 = ($verdacht ? '[Spam?] ' : '') . $art . ' über ' . $c['domain'] . ': ' . $name;
    $h1 = '<h1 style="margin:0 0 6px;font-size:21px;line-height:1.3;color:#1b1b19;">' . rahmen_h($art) . ' von ' . rahmen_h($name) . '</h1>'
        . '<p style="margin:0 0 14px;color:#55544e;font-size:14px;">Eingegangen am ' . rahmen_h($zeit) . ' über ' . rahmen_h($herkunft) . '</p>'
        . $tabelle;
    $t1 = "$art von $name\nEingegangen am $zeit über $herkunft\n\n" . $text;
    $ok = rahmen_senden($c['kontakt'], $b1, $t1, rahmen_mail_html($b1, $h1), rahmen_adresse($name, $email));

    // 2) Bestätigung an den Kunden: Antworten geht an die Kontaktadresse des Geschäftsfelds
    if ($ok) rahmen_ip_merken();
    if ($ok && !$verdacht) {
        $b2 = 'Ihre ' . $art . ' bei ' . $c['feld'];
        $ds = 'https://' . $c['domain'] . '/datenschutz/';
        $h2 = '<p style="margin:0 0 16px;">Guten Tag ' . rahmen_h($name) . ',</p>'
            . '<p style="margin:0 0 16px;">danke für Ihre ' . rahmen_h($art) . '. Sie ist bei mir angekommen. <strong>Sie hören spätestens am nächsten Werktag von mir.</strong></p>'
            . '<p style="margin:0 0 4px;color:#55544e;font-size:14px;">Ihre Angaben</p>' . $tabelle
            . '<p style="margin:0 0 16px;">Eilt es? Rufen Sie mich an unter <a href="' . rahmen_h($c['tel_href']) . '" style="color:#1b1b19;font-weight:bold;">' . rahmen_h($c['telefon']) . '</a> oder schreiben Sie mir per <a href="' . rahmen_h($c['whatsapp']) . '" style="color:#1b1b19;font-weight:bold;">WhatsApp</a>. Sie können auch einfach auf diese E-Mail antworten.</p>'
            . '<p style="margin:0 0 20px;">Viele Grüße<br>Lucas Orth</p>'
            . '<p style="margin:0 0 8px;color:#8a887f;font-size:12px;">Sie erhalten diese E-Mail, weil Sie auf ' . rahmen_h($c['domain']) . ' eine ' . rahmen_h($art) . ' gestellt haben. Wie ich Ihre Angaben verwende, steht in der <a href="' . rahmen_h($ds) . '" style="color:#55544e;">Datenschutzerklärung</a>.</p>';
        $t2 = "Guten Tag $name,\n\ndanke für Ihre $art. Sie ist bei mir angekommen. Sie hören spätestens am nächsten Werktag von mir.\n\n"
            . "Ihre Angaben:\n" . $text
            . "\nEilt es? Rufen Sie mich an unter {$c['telefon']} oder schreiben Sie per WhatsApp: {$c['whatsapp']}\nSie können auch einfach auf diese E-Mail antworten.\n\n"
            . "Viele Grüße\nLucas Orth\n\n--\n{$c['person']} · {$c['feld']}\n{$c['strasse']}, {$c['plz']} {$c['ort']}\nTelefon {$c['telefon']} · {$c['kontakt']}\nhttps://{$c['domain']}/\n\n"
            . "Datenschutzerklärung: $ds\n";
        rahmen_senden($email, $b2, $t2, rahmen_mail_html($b2, $h2), rahmen_adresse($c['feld'] . ' | Lucas Orth', $c['kontakt']));
    }
    return $ok;
}
