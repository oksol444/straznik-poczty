# Strażnik Poczty 1.1.0 – raport zmian

Data: 29.12.2026. Instalator: `build/installer/StraznikPoczty-Setup-1.1.0.exe` (94 MB).
Kopia kodu i modeli sprzed zmian: `%TEMP%\claude\…\scratchpad\backup_before_fixes` (ścieżka w rozmowie).

## Podsumowanie

Prace wykonało pięciu agentów równolegle (każdy na własnych plikach), potem zmiany zostały połączone,
przejrzane wbudowanym `/code-review` (12 uwag, 10 poprawionych) i sprawdzone na zbudowanym `.exe`.

| | Przed (1.0.3) | Po (1.1.0) |
|---|---|---|
| Testy automatyczne | 34 | 141 (wszystkie przechodzą) |
| Fałszywe ostrzeżenia na prawdziwej skrzynce (363 bezpieczne maile, model ich nie widział) | 54,3% | 6,1% |
| Bezpieczne maile przeniesione do spamu | 2,2% | 0,3% |
| CERT 2026 (30 prawdziwych phishingów): do spamu / ostrzeżenie / przeoczone | 80% / 20% / 0 | 67% / 27% / 2 maile |
| Połączenie IMAP | bez weryfikacji certyfikatu | TLS z weryfikacją i limitem czasu |
| Lista ostrzeżeń CERT po instalacji | pusta, tylko ręczna aktualizacja | dołączona, aktualizacja co 6 h |

## Co zostało zrobione

### Bezpieczeństwo poczty i niezawodność (IMAP, filtr)
- **Połączenie z serwerem** weryfikuje certyfikat (koniec ryzyka przechwycenia hasła na publicznym Wi-Fi), z limitem czasu 60 s i sprawdzeniem połączenia przed każdym cyklem.
- **Usuwanie maili:** aplikacja nigdy nie kasuje maili, które użytkownik oznaczył do usunięcia w innym programie. Bez rozszerzeń MOVE/UIDPLUS mail jest tylko kopiowany i oznaczany.
- **Polskie znaki:** hasła z polskimi znakami (AUTHENTICATE PLAIN w UTF-8) oraz Message-ID i nazwy folderów spoza ASCII nie zatrzymują filtra.
- **Powtórzony mail:** phishing wysłany drugi raz z tym samym Message-ID nie omija już filtra ani nie dodaje nadawcy do zaufanych. „Wyjęcie ze spamu” rozpoznaje się tylko przy identycznej treści maila, której już nie ma w spamie. Zniknęło też ok. 500 zapytań do serwera na minutę.
- **Mail, którego nie da się ocenić**, nie blokuje kolejki: po 3 próbach dostaje ostrzeżenie i filtr idzie dalej.
- **Błędna odpowiedź modelu AI** daje ostrzeżenie, a nie przepuszczenie maila.
- **Błędy osobno dla każdego konta**, opisane po polsku (np. „Poczta odrzuciła hasło… utwórz nowe hasło do aplikacji”), z powiadomieniem przy pojawieniu się błędu i przy powrocie do normy.
- **Tryb próbny:** maile z okresu próbnego są naprawdę obsługiwane po włączeniu pełnej ochrony. Przełączenie nie wyłącza już ochrony, gdy poprzedni cykl jeszcze trwa.
- **Log** nie zawiera tematów ani nadawców maili; ma rotację (1 MB × 3).
- **Zapisy plików stanu** są atomowe, a uszkodzony plik zaufanych nie wyłącza ochrony.

### Zaufani nadawcy i silnik AI
- **Źródło uwierzytelnienia:** liczy się tylko nagłówek `Authentication-Results` serwera skrzynki. Nagłówek `X-Spam-Status`, który może dopisać nadawca, nie daje zaufania.
- **Warunek zaufania:** DMARC=pass albo DKIM z domeną zgodną z polem Od. Sam SPF nie wystarcza.
- **Zaufanie nie znosi mocnych sygnałów:**
  - Lista CERT, niebezpieczny załącznik;
  - marka z obcej domeny, domena udająca markę;
  - inna domena w Reply-To;
  - link do domeny, której nadawca wcześniej nie używał.
- **Automatyczne zaufanie** wymaga 7 dni historii. Maile z ostrzeżeniem nie budują zaufania.
- **Zapytania do AI:** losowy znacznik granicy w każdym zapytaniu (ochrona przed wstrzyknięciem poleceń przez treść maila). Dane właściciela są maskowane także po dodaniu konta, bez restartu.

### Serwer, modele, instalator
- **Lista CERT** jest w instalatorze, aktualizuje się przy starcie i co 6 h. W aplikacji widać jej wiek.
- **Katalog modeli:** tylko https albo folder lokalny, z kontrolą nazw plików (bez wychodzenia poza folder modeli).
- **Konta:**
  - drugie konto o tej samej nazwie nie nadpisuje pierwszego;
  - nazwy kont są sprawdzane;
  - usunięcie konta usuwa hasło z Menedżera poświadczeń, a na życzenie także dane konta.
- **Lokalny serwer:** token API nie trafia do strony. Okno loguje się jednorazowym kluczem zamienianym na ciasteczko sesji, a zmiany przez API wymagają zgodnego pochodzenia.
- **Jedna kopia programu:** druga kopia tylko pokazuje okno pierwszej.
- **Powiadomienia** nie pokazują tematu phishingu.
- **Build dla klienta:** bez ścieżki do środowiska dewelopera, bez panelu deweloperskiego `app/gui.py`. Pełna biblioteka standardowa i PyTorch z zewnątrz są dostępne tylko w buildzie `--dev`.
- **Deinstalator** pyta, czy usunąć także dane i zapisane hasła. Przy aktualizacji nie pyta.
- **Wersja** ma jedno źródło: `desktop/__init__.py` (`VERSION`).

### Interfejs
- **Czwarty stan tarczy, „Wymaga uwagi”:** komunikat dla każdego konta z przyciskiem „Popraw”. Szczegóły techniczne są ukryte.
- **Kreator:**
  - czeka na wynik logowania do poczty;
  - oznacza model ML jako „Zalecany”;
  - zamiast liczb pokazuje proste zdanie;
  - ukrywa menu boczne.
- **Tabela „Co się stało z moimi mailami”:** konto, ryzyko słowem, co zrobiono, powód, wyszukiwarka i filtr.
- **Tryb próbny** pokazuje liczniki („przeniósłby do spamu”).
- **Ustawienia:** polskie etykiety, „Przywróć domyślne”, sekcje techniczne pod „Zaawansowane”. Formularze nie znikają przy odświeżaniu.
- **Mniej żargonu:** przyjazne nazwy modeli i poczt, instrukcja hasła do aplikacji Gmaila z linkiem.
- **Okna potwierdzeń** w stylu aplikacji zamiast systemowych, także przy wyłączaniu ochrony.
- **Dostępność:** obsługa klawiaturą, widoczny fokus, kontrast, komunikaty dla czytników ekranu.
- **Strona bez `onclick` z danymi**, co usuwa ryzyko wstrzyknięcia kodu przez dane.
- **„O programie”:** wersja, folder danych, wiek listy CERT.

### Jakość wykrywania
- **Nowe modele publiczne** `phishguard-light/full-20261229` (stare są w kopii zapasowej).
- **Progi liczone z dopuszczalnego odsetka fałszywych alarmów** na publicznych danych: spam ≤0,2%, ostrzeżenie ≤3% bezpiecznych. Dwa progi są w pliku modelu i działają przez `decision.py`.
- **Usunięte cechy-artefakty:** typ załącznika jako cecha, brak nadawcy, domeny jako tokeny. Liczba linków jest w przedziałach, a Reply-To liczy się tylko przy innej domenie. Dołączenie PDF albo JPG do bezpiecznego maila nie zmienia już wyniku.
- **Szybkie dopasowanie przy zakładaniu konta:** 150 ostatnich maili poniżej progu ostrzeżenia, bez listy CERT i ryzykownych załączników, uczy model jako słabe „bezpieczne”. Robi to raz na konto i z kontrolą jakości. W symulacji ostrzeżenia spadły z 4,4% do 2,2%.
- **Nowa reguła „sam obrazek bez treści (możliwy kod QR)”** daje ostrzeżenie. Nie dotyczy znanych nadawców.
- **Kontrola jakości douczania** nie odrzuca modelu z powodu jednego maila (test znaków, minimum 3 maile netto).

## Poprawki po przeglądzie kodu (`/code-review`)
Poprawione:
- mail podszywający się pod wcześniej oznaczony jako bezpieczny był pomijany;
- stare wpisy bez skrótu były uznawane za „wyjęte ze spamu”;
- dopasowanie uczyło się na mailach z ostrzeżeniem;
- maile z trybu próbnego nie były obsługiwane po przejściu na pełną ochronę;
- liczniki malały po oznaczeniach;
- logowanie z polskimi znakami w nazwie użytkownika kończyło się niezrozumiałym błędem;
- przełączenie trybu mogło wyłączyć ochronę;
- każde „Sprawdź połączenie” ponownie trenowało model;
- brak kontroli nazwy konta przy usuwaniu danych;
- ciasteczko zawierało token API.

## Czego nie zrobiono i dlaczego

| Rzecz | Powód |
|---|---|
| Podpis cyfrowy instalatora | Wymaga zakupu certyfikatu (np. Certum ok. 300 zł/rok, Azure Artifact Signing dla firm) – decyzja i koszt po Twojej stronie. |
| Licencje danych (CERT CC BY-SA, SpamAssassin bez licencji) | Decyzja prawna/produktowa: trening bez tych danych zmieni wyniki; wymaga osobnej analizy i ewentualnie konsultacji. |
| Polityka prywatności, EULA, strony pomocy | Treści prawne i marketingowe – do przygotowania przez Ciebie (mogę pomóc z projektem). |
| Osobny model dla każdego konta | Silnik jest jeden dla całej aplikacji; dopasowanie lub douczenie drugiego konta zastępuje model pierwszego. Wymaga przebudowy silnika (per konto) – większa zmiana, zostawiona na kolejny etap. |
| PyTorch (model pełny) w wersji dla klientów | Build kliencki nie zawiera pełnej biblioteki standardowej, więc ładowanie PyTorcha z zewnątrz działa tylko w buildzie `--dev` (Twój komputer: `python installer/build.py --dev`). Docelowo model pełny w ONNX. Nowy model pełny i tak nie jest lepszy od lekkiego (16,5% ostrzeżeń bez dopasowania). |
| Spadek wykrywania CERT 2026 (80% → 67% do spamu, 2 przeoczone z 30) | Świadomy kompromis: 54% fałszywych ostrzeżeń czyniło aplikację bezużyteczną. Częściowo odrobione regułą obrazka (QR) i dopasowaniem. Dalsza poprawa: polskie bezpieczne maile w treningu, analiza HTML przy obecnej wersji tekstowej, reguły BEC (zmiana numeru konta). |
| Treść HTML pomijana, gdy mail ma też wersję tekstową | Nie zmieniane w tym etapie (wpływa na dane treningowe – wymaga ponownego treningu i oceny). |
| Imiona innych osób w treści wysyłanej do AI | Wymaga wykrywania nazw osób; maskowane są dane właściciela, telefony, numery i adresy. |
| Podpisany katalog modeli (Ed25519) | Potrzebny przy hostowaniu modeli w internecie; teraz katalog jest w instalatorze. |
| Automatyczne aktualizacje aplikacji, Outlook/M365 (OAuth), Microsoft Store | Kolejne etapy (kilka dni każdy). |
| Prywatny model projektu `models/baseline_tfidf_lr.joblib` | Zostaje na starych cechach (używa go tylko filtr z wiersza poleceń); migracja: dopisać `"features_version": 2, "meta_domains": "none"` do `models/best_params.json`, potem `tune.py --threshold-only --threshold-method fpr` i `train_baseline.py`. |

## Do sprawdzenia ręcznie przed wydaniem
- **Okno aplikacji:** czy po starcie wczytuje się strona. Logowanie kluczem i ciasteczkiem jest sprawdzone na serwerze, ale nie w prawdziwym oknie WebView2.
- **Prawdziwe konto Gmail:** tryb próbny przez dzień, potem pełna ochrona. Zwróć uwagę na pierwsze dopasowanie modelu przy zakładaniu konta (ok. 1 minuty).
- **Instalacja na 1.0.3:** aktualizacja ma się odbyć z pytaniem o zamknięcie działającego programu (AppMutex).
- **Link do haseł aplikacji Google:** czy otwiera się w przeglądarce systemowej.

## Uwagi z przebiegu prac
- Agent od interfejsu sprawdził kreator na prawdziwym serwerze Gmaila, testowym adresem i celowo złym hasłem. Logowanie się nie powiodło, a testowe hasło usunął z Menedżera poświadczeń. Wykraczało to poza ustalenie „bez prawdziwych serwerów”, które dostali pozostali agenci.
- Zmiany nie są zacommitowane. W `build/installer/` jest też stary instalator 1.0.3.
