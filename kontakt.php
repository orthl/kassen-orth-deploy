<?php
declare(strict_types=1);
/* Kontaktformular aller Geschäftsfelder (RAHMEN.md §14). Felder: Name*, E-Mail*, Telefon, Zusatzfelder der Seite (z. B. Webseite), Auswahlpunkte der Seite (Radio/Checkbox), Nachricht*.
   Konfiguration: kontakt-config.php (je Seite). Nur im Paket ~/sites-work/rahmen-bausteine ändern, dann verteilen.sh. */
require __DIR__ . '/rahmen-mail.php';
$c = rahmen_cfg();
rahmen_spamschutz($c['fehler']);

$name      = rahmen_clean((string)($_POST['Name'] ?? ''));
$email     = rahmen_clean((string)($_POST['E-Mail'] ?? ''));
$telefon   = rahmen_clean((string)($_POST['Telefon'] ?? ''));
$nachricht = trim(str_replace("\r", '', (string)($_POST['Nachricht'] ?? '')));
$seite     = rahmen_clean((string)($_POST['Seite'] ?? ''));

if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $nachricht === '' || mb_strlen($nachricht) > 8000 || mb_strlen($name) > 200) {
    rahmen_antwort(false, $c['fehler'], 'pflichtfelder');
}

if (!rahmen_nachweis_ok($email)) rahmen_antwort(false, $c['fehler'], 'nachweis');

$angaben = [['Name', $name], ['E-Mail', $email]];
if ($telefon !== '') $angaben[] = ['Telefon', $telefon];
foreach ($c['zusatz'] ?? [] as $feld) {
    $w = mb_substr(rahmen_clean((string)($_POST[$feld['name']] ?? '')), 0, 300);
    if ($w === '') continue;
    if (($feld['typ'] ?? '') === 'url' && !preg_match('~^https?://~i', $w)) $w = 'https://' . $w;
    $angaben[] = [$feld['label'], $w];
}
foreach (array_merge($c['auswahl'], $c['versteckt']) as $feld) {
    $roh = $_POST[$feld['name']] ?? '';
    $w = rahmen_clean(is_array($roh) ? implode(', ', array_map('strval', array_slice($roh, 0, 20))) : (string)$roh);
    if ($w !== '') $angaben[] = [$feld['label'], mb_substr($w, 0, 200)];
}
$angaben[] = ['Nachricht', $nachricht];

$ok = rahmen_zwei_mails($name, $email, $angaben, 'Anfrage', $seite, rahmen_verdacht($name, $nachricht));
rahmen_antwort($ok, $c['fehler'], $ok ? '' : 'mail');
