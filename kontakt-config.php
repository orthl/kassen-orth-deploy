<?php
// ERZEUGT von verteilen.sh aus rahmen-seite.json – nicht von Hand ändern.
return json_decode(<<<'JSON'
{
 "domain": "kassen-orth.de",
 "feld": "Kassen Orth",
 "kontakt": "info@lucas-orth.de",
 "absender": "info@lucas-orth.de",
 "farbe": "#b93c0e",
 "danke": "/danke/",
 "fehler": "/?fehler=1#kontakt",
 "max_pro_stunde": 5,
 "person": "Lucas Orth",
 "strasse": "Hundscheiderweg 4",
 "plz": "66679",
 "ort": "Losheim am See",
 "telefon": "+49 176 4655 1183",
 "tel_href": "tel:+4917646551183",
 "whatsapp": "https://wa.me/4917646551183",
 "zusatz": [],
 "auswahl": [
  {
   "name": "Branche",
   "label": "Ihre Branche"
  },
  {
   "name": "Anzahl_Kassen",
   "label": "Wie viele Kassen?"
  }
 ],
 "versteckt": [
  {
   "name": "Paket",
   "label": "Paket"
  }
 ]
}
JSON, true, 512, JSON_THROW_ON_ERROR);
