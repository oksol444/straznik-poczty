# „Potwierdź numer telefonu”: phishing na klientów czterech polskich banków, marzec 2022

| | |
|---|---|
| **Oznaczenie** | TLP:CLEAR |
| **Data raportu** | 29.12.2026 |
| **Autor** | [uzupełnij] |
| **Odbiorcy** | zespoły bezpieczeństwa banków, administratorzy poczty |
| **Charakter** | analiza historyczna na danych publicznych |

## Najważniejsze wnioski

W dniach 10–12 marca 2022 r. na adresy jednej z polskich uczelni trafiały maile podszywające się pod **ING, Santander, BNP Paribas i mBank**. Pod pretekstem potwierdzenia „bezpiecznego numeru telefonu” prowadziły do fałszywej strony banku. Według ostrzeżenia Santandera celem były login i hasło do bankowości.

1. **To jedna kampania** (pewność wysoka). Maile różnią się prawie tylko nazwą banku, datą i linkiem. Ten sam tekst opisały niezależnie media.
2. **Maile wysłano prawdopodobnie z przejętych skrzynek** klientów kanadyjskiego dostawcy internetu (pewność średnia).
3. **Fałszywe strony umieszczono prawdopodobnie na przejętych witrynach zwykłych firm** (pewność średnia).
4. **Ci sami sprawcy mogli atakować też klientów banków z innych krajów** (pewność niska). W podobnych mailach z sierpnia 2022 r. zostały niepodmienione nazwy HSBC i DKB, ale ich związek z marcową kampanią nie jest pewny.

Najważniejsza lekcja: filtr oparty na reputacji nadawcy i domeny był tu słabą ochroną. Wszystkie zbadane kopie przeszły przez filtr odbiorcy z wynikiem ok. −1,9 przy progu 5.

## Oś czasu (UTC)

| czas | zdarzenie | źródło |
|---|---|---|
| 17.02, 12:32 | podobny mail „PKO Bank Polski”, usługa IKO | zbiór |
| 19.02, 13:36 | podobny mail „lNGBANK”, usługa Moje ING Mobile | zbiór |
| **10.03, 10:25** | ING, pierwszy mail kampanii w zbiorze | zbiór |
| 10.03, 10:43 | ING, ta sama skrzynka, dwóch odbiorców | zbiór |
| 10.03, 12:51 | Santander | zbiór |
| 10.03, 13:52 | BNP Paribas | zbiór |
| 10.03 | Santander publikuje ostrzeżenie „Bezpieczny numer” | [1] |
| **12.03, 12:30 i 12:32** | mBank, nowa domena i krótszy termin | zbiór |
| 12.03 | Telepolis opisuje falę; cytowany wpis mówi o kilku mailach dziennie | [2] |
| 13.03 | Instalki.pl cytuje treść maila | [3] |
| 14.03 | strona główna `waggonermedia[.]com` zwraca w archiwum błąd 404 | [5] |
| 16.03 | PCRisk opisuje wariant BNP Paribas z trzecią domeną | [4] |
| 17–24.08 | podobne maile „BNP Paribas” z resztkami nazw „Hsbc Secure Key” i „Dkb” | zbiór |

## Analiza

### Przynęta

> „Musisz zakończyć aktualizację przed 30.03.2022, w przeciwnym razie Twoje konto zostanie zablokowane i będziesz musiał odwiedzić jeden z naszych oddziałów…”

- Presja czasu i groźba blokady. Termin to 30.03, a w mailach „mBanku” 15.03, czyli trzy dni od wysłania.
- Stopka każdego banku kończy się nieistniejącą nazwą z holenderskim skrótem „NV”, np. „Santander Bank NV Polska”. Skrót pasuje do grupy ING, więc wersja dla ING mogła być pierwowzorem (pewność niska).
- Nazwę ING zapisano jako „lNG”, z małą literą L zamiast I. Może to utrudniać wykrywanie po nazwie marki.

### Nadawca

Maile wyszły z czterech skrzynek w domenach `ns.sympatico[.]ca` i `nf.sympatico[.]ca`. Za przejęciem skrzynek, a nie podrobieniem adresu, przemawiają:

- wynik `SPF_PASS` w nagłówku `X-Spam-Status` wszystkich ośmiu rekordów,
- identyfikator `User-Agent: OWM Mail 3`, wspólny dla kompletnych wiadomości,
- cztery różne skrzynki u jednego dostawcy w ciągu trzech dni.

Zastrzeżenie: w zbiorze brakuje nagłówków `Received`, więc nie da się w pełni wykluczyć, że `X-Spam-Status` dopisał ktoś inny niż serwer odbiorcy.

### Wklejone prawdziwe newslettery

Pod phishingiem znajdowała się treść prawdziwych wiadomości: newslettera niemieckiego o2 (ING, Santander) i rachunku amerykańskiego operatora Spectrum (mBank). Autorzy zbioru zapisali część z nich jako osobne maile, ale identyczny znacznik MIME i czas co do sekundy pokazują, że to jedna wiadomość.

Możliwe wyjaśnienia: oszukanie filtrów treścią wyglądającą na legalną albo przerabianie cudzych wiadomości funkcją „prześlij dalej” (tematy zaczynają się od „Fwd:”). Dane nie pozwalają wybrać między nimi.

### Infrastruktura

| domena | rejestracja | czym była | rola |
|---|---|---|---|
| `dataentrysolindia[.]com` | 16.12.2018 | strona indyjskiej firmy wprowadzającej dane | ING, Santander, BNP Paribas |
| `waggonermedia[.]com` | 06.04.2000 | nagrania i podcasty religijne | mBank |
| `wisewaysconsulting[.]com` | 16.03.2008 | nie sprawdzono | BNP Paribas, według PCRisk [4] |

Domeny powstały od 3 do 22 lat przed kampanią. Dwie pierwsze mają w Internet Archive ślady zwykłej działalności sprzed kampanii i po niej. To typowy obraz przejętej witryny, a nie domeny założonej do oszustwa. Ścieżki `/images`, `/includes` i `/readme.php` udają zwykłe pliki strony.

Nie widzieliśmy samych fałszywych stron. Ich działanie znamy tylko z opisów [1][2][3].

### Szersza fala: luty–sierpień 2022

W tym samym zbiorze są podobne maile z 17 i 19 lutego (PKO BP, ING) oraz 19 i 24 sierpnia (BNP Paribas). Łączy je z kampanią kanadyjski dostawca lub ten sam identyfikator klienta poczty, schemat „aktywuj usługę bezpieczeństwa”, wklejone cudze wiadomości i w dwóch przypadkach plik `/readme.php`. Treść i domeny są jednak inne, więc wspólny sprawca to **hipoteza o pewności niskiej do średniej**.

## Rozważone hipotezy

| pytanie | hipoteza przyjęta | alternatywa | co by rozstrzygnęło |
|---|---|---|---|
| Kto wysyłał? | jeden operator w dniach 10–12.03 (średnia) | kilka osób z tym samym gotowym zestawem | kod fałszywych stron, logi serwerów |
| Skąd skrzynki? | przejęte konta (średnia) | podrobiony nadawca | pełne nagłówki, informacja od dostawcy |
| Czyje strony? | przejęte witryny (średnia) | domeny odkupione przez oszusta | historia właścicieli i hostingu |

**Atrybucja:** brak podstaw do wskazania konkretnej grupy lub kraju. Kanadyjskie skrzynki i indyjska strona to prawdopodobnie ofiary, a nie pochodzenie sprawcy.

## MITRE ATT&CK (wersja 20.2)

| technika | uzasadnienie | pewność |
|---|---|---|
| [T1598.003](https://attack.mitre.org/techniques/T1598/003/) Phishing for Information: Spearphishing Link | link do strony wyłudzającej dane logowania | wysoka |
| [T1684.001](https://attack.mitre.org/techniques/T1684/001/) Impersonation | podszycie się pod cztery banki | wysoka |
| [T1586.002](https://attack.mitre.org/techniques/T1586/002/) Compromise Accounts: Email Accounts | wysyłka z prawdopodobnie przejętych skrzynek | średnia |
| [T1584.004](https://attack.mitre.org/techniques/T1584/004/) Compromise Infrastructure: Server | fałszywe strony na prawdopodobnie przejętych witrynach | średnia |

Celem było wyłudzenie danych, dlatego użyto T1598.003. Automatyczny eksport STIX stosuje ogólniejsze dla phishingu T1566.002.

## Rekomendacje

**Administratorzy poczty**
1. Porównuj nazwę wyświetlaną z domeną nadawcy. Nazwa banku przy domenie zagranicznego dostawcy internetu to mocny sygnał, który wykryłby każdy kompletny mail kampanii.
2. Przed porównaniem nazw marek normalizuj podobne znaki (l/I, cyrylica).
3. Nie traktuj wyniku SPF jako dowodu wiarygodności. Potwierdza tylko, że serwer mógł wysyłać pocztę danej domeny.

**Banki**
1. Szukaj szablonu po stałych zdaniach, a nie po domenach. Domeny zmieniały się w ciągu dwóch dni, a tekst nie.
2. Zgłaszaj przejętą witrynę właścicielowi i hostingowi, a nie tylko do list blokad.

**Odbiorcy**
- Nie loguj się do banku z linku w mailu. Podejrzaną wiadomość zgłoś na [incydent.cert.pl](https://incydent.cert.pl/).

## Wskaźniki

**Mają znaczenie historyczne. Nie blokuj dziś całych domen:** należą prawdopodobnie do zwykłych firm.

| typ | wartość | uwagi |
|---|---|---|
| URL | `hxxps://dataentrysolindia[.]com/images` | ING, 10.03.2022 |
| URL | `hxxps://dataentrysolindia[.]com/includes` | Santander, BNP Paribas, 10.03.2022 |
| URL | `hxxps://waggonermedia[.]com/readme[.]php` | mBank, 12.03.2022 |
| domena | `wisewaysconsulting[.]com` | BNP Paribas, za PCRisk [4] |
| tekst | „potwierdzającą Twój bezpieczny numer telefonu, dzięki czemu możesz bez wyjątku nadal korzystać” | najtrwalszy ślad |
| temat | „Fwd:Potwierdzenie numeru telefonu!”, „Fwd:Potwierdzenie podstawowego numeru telefonu!”, „RE:Wazny!” | |

Adresów skrzynek nadawców nie publikujemy, bo prawdopodobnie należą do osób, którym je przejęto.

## Czego nie wiemy

- Jak wyglądały i działały fałszywe strony oraz ile osób podało dane.
- Jaka była skala. Zbiór obejmuje głównie jedną uczelnię; o masowej wysyłce mówią tylko media.
- Jak przejęto skrzynki i witryny.
- Kto stoi za kampanią.

## Metoda i ograniczenia

- **Dane:** 8 rekordów ze zbioru [PhishPLENS](https://zenodo.org/records/23579138) (CC BY 4.0), czyli **6 różnych wiadomości**. Jedną zapisano dla dwóch odbiorców, a z innej wydzielono newsletter.
- **Grupowanie:** wykonał je automatycznie [Strażnik Poczty](../../src/campaigns.py), a wynik sprawdzono z treścią maili.
- **Infrastruktura:** RDAP, crt.sh, Google DNS i Internet Archive, sprawdzone 29.12.2026. Samych domen nie odwiedzano. Zapytanie o archiwum `dataentrysolindia[.]com` z marca 2022 r. nie powiodło się.
- Zbiór jest zanonimizowany, a część linków skrócono do samej domeny.
- Raport przygotowano z pomocą asystenta AI (Claude Code).

## Źródła

1. Santander Bank Polska (dziś Erste Bank Polska), [Trwa wysyłka fałszywych e-maili „Bezpieczny numer”](https://www.erste.pl/aktualnosci/phishing-bezpieczny-numer), 10.03.2022
2. Telepolis, [Atak na pieniądze Polaków](https://www.telepolis.pl/tech/bezpieczenstwo/bnp-santander-ing-atak-hakerzy), 12.03.2022
3. Instalki.pl, [Bank prosi o potwierdzenie podstawowego numeru telefonu?](https://www.instalki.pl/news/bezpieczenstwo/bank-prosi-o-potwierdzenie-podstawowego-numeru-telefonu-te-maile-to-oszustwo/), 13.03.2022
4. PCRisk, [BNP PARIBAS email scam](https://www.pcrisk.com/removal-guides/23322-bnp-paribas-email-scam), 16.03.2022
5. Internet Archive, [kopia z 14.03.2022](https://web.archive.org/web/20220314184005/http://waggonermedia.com/) (błąd 404)
