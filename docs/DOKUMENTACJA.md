# Strażnik Poczty: dokumentacja techniczna

Projekt uczenia modelu AI do rozpoznawania maili phishingowych.

## Struktura

- `data/raw/` – surowe zbiory danych (maile)
- `data/processed/` – dane po wstępnym przetworzeniu
- `src/` – kod źródłowy (przetwarzanie, trening, predykcja)
- `models/` – wytrenowane modele
- `reports/` – raporty z treningu, strojenia i porównań wariantów
- `app/` – filtr skrzynki (IMAP) i panel ustawień
- `desktop/` – aplikacja na komputer „Strażnik Poczty”
- `dist_models/` – publiczne modele do pobrania w aplikacji (`src/export_public_model.py`)
- `installer/` – budowanie instalatora Windows

## Dane

| Źródło | Zawartość | Licencja |
|---|---|---|
| [PhishPLENS](https://zenodo.org/records/23579138) | PL/EN, phishing + bezpieczne + spam, `data/raw/phishplens/` | CC BY 4.0 |
| [Nazario Phishing Corpus](https://monkey.org/~jose/phishing/) 2023-2025 | EN, sam phishing (mbox), `data/raw/nazario/` | CC BY 4.0 |
| [SpamAssassin Public Corpus](https://spamassassin.apache.org/old/publiccorpus/) easy_ham | EN, same bezpieczne (2002), `data/raw/spamassassin/` | wolne do użytku |

```
python -I src/phishplens_to_csv.py   # PhishPLENS .eml           -> data/processed/phishplens.csv
python -I src/mailbox_to_csv.py      # Nazario mbox + easy_ham    -> data/processed/nazario.csv, spamassassin.csv
python -I src/jsonl_to_csv.py        # CERT (test) + synth (trening) -> data/processed/cert_pl.csv, synth_pl.csv
python -I src/clean_dataset.py       # łączenie + czyszczenie     -> data/processed/dataset_clean.csv
```

Źródła ręczne (JSONL):
- `data/raw/cert_pl/` – 30 prawdziwych maili phishingowych przepisanych ze zrzutów ekranu z
  [moje.cert.pl](https://moje.cert.pl/komunikaty/) (CC BY-SA 4.0). **Tylko do testu.**
- `data/raw/synth_pl/` – 75 polskich maili phishingowych napisanych na wzór typów z Nazario
  i 75 bezpiecznych w tym samym stylu. **Tylko do treningu.**

Do treningu używaj `dataset_clean.csv` (phishing vs ham). Kolumna `id` służy tylko do odszukania
oryginału i do podziału wyników per źródło - nie jest cechą. Wspólne parsowanie maili: `src/email_features.py`.

`src/clean_dataset.py` usuwa to, po czym model rozpoznawałby źródło danych zamiast phishingu: klasę spam, inne języki,
duplikaty, stopki list, znaczniki w temacie, lata i godziny, pseudonimy z korpusów oraz dane właściciela skrzynki
(zamieniane na `<NAME>`, `<ORG>`, `<ORG_DOMAIN>`, `<FREEMAIL>`, `<YEAR>`, `<TIME>`).

Uwaga: surowe maile (zwłaszcza Nazario) zawierają prawdziwe złośliwe linki - czytaj je tylko jako tekst.

## Model bazowy

```
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python src/tune.py             # (opcjonalnie, ~11 min) strojenie -> models/best_params.json
.venv/Scripts/python src/train_baseline.py   # -> models/baseline_tfidf_lr.joblib, reports/baseline_report.md
```

`tune.py` sprawdza siatkę parametrów (C, n-gramy słów i znaków, min_df, długość treści) i wybiera
najlepszą według: walidacji krzyżowej, % fałszywych alarmów na nieznanej skrzynce i wyników na
polskim PhishPLENS, którego model nie widział. Zbiór CERT nie jest używany przy strojeniu.
`train_baseline.py` używa `models/best_params.json` automatycznie (`--default-params` – domyślne).

## Decyzja: dwa progi (OBOWIĄZKOWE w aplikacji)

| wynik (model + reguły załączników) | decyzja | znaczenie |
|---|---|---|
| ≥ próg `spam` (precyzja ≥99%) | `spam` | przenieś do spamu |
| ≥ próg `warning` (precyzja ≥95%) | `warning` | zostaw w skrzynce, dodaj ostrzeżenie w temacie |
| poniżej | `ok` | bez zmian |

- Progi liczy `tune.py` z walidacji krzyżowej (`--threshold-only` ~1 min), zapisuje w
  `models/best_params.json` → `thresholds`, a `train_baseline.py` wpisuje je do pliku modelu.
- **Aplikacja podejmuje decyzję wyłącznie przez `src/decision.py`** (`load_bundle()` + `classify()`).
  Nie wpisuj progów na sztywno i nie używaj progu 0,5. Bez progów w pliku modelu `decision.py`
  zgłasza `ThresholdError`, zamiast działać na wartościach domyślnych.
- Po każdej zmianie danych: `tune.py --threshold-only` → `train_baseline.py`.

TF-IDF (słowa + n-gramy znakowe + domeny nadawcy/linków/typy załączników) i regresja logistyczna.
Wynik modelu jest uzupełniany regułami załączników (`src/attachment_rules.py`), łączonymi jak dwa
niezależne sygnały: `wynik = 1 − (1 − model) × (1 − waga)`. Pliki wykonywalne, skrypty, obrazy dysków,
nietypowe archiwa, załączniki HTML/SVG i podwójne rozszerzenia mają wagę 0,8 (wynik ≥ 0,8, ale nie 100%);
`.rar`, `.7z`, dokumenty z makrami i stare `.xls`/`.doc` – wagę 0,25.
Maile wygenerowane (`synth_pl`) są wyłączone flagą `USE_SYNTHETIC` w `src/clean_dataset.py`.
Raport zawiera wyniki per źródło i język, test przenoszenia (publiczne EN -> PhishPLENS),
krzywą uczenia, najsilniejsze cechy i listę błędów.

## Ulepszenia (listopad 2026)

Każda zmiana porównana kontrolowanie (`src/compare.py`: te same 5 podziałów, własne progi z walidacji
krzyżowej dla każdego wariantu, CERT 2026 tylko jako test).

| Zmiana | Pliki | Wynik |
|---|---|---|
| **Cechy marki/domeny/linków** (marka w nazwie nadawcy z obcej domeny, domeny udające markę, skracacze, IP, punycode, podejrzane TLD, „@” w URL) | `src/features.py` | CERT → spam 73% → 83%, phishing → spam 89% → 92% |
| **Lista ostrzeżeń CERT** (reguła, waga 0,9) | `src/update_blocklist.py`, `src/scoring.py` | brak trafień w danych testowych – działa na bieżących kampaniach; aktualizuj codziennie |
| **Zaufani nadawcy** (znani z historii + DKIM/SPF/DMARC pass; nigdy usługi-przekaźniki typu Google Drive) | `src/trusted_senders.py`, `src/build_trusted.py` | ostrzeżenia na nieznanej skrzynce 42% → 3%, 0 maili phishingowych uznanych za zaufane |
| **Embeddingi zdań** (multilingual-e5-base, waga 3, GPU) | `src/features.py` (`EmbeddingFeatures`) | wykrywalność przy precyzji 99% 91,5% → 93,9%, CERT → spam 83% → 87%, polskie bezpieczne z nieznanego źródła oznaczane 80% → 13%; koszt: ostrzeżenia na nieznanej skrzynce 3% → 11,5% |
| ~~Douczany XLM-RoBERTa~~ (sam / uśredniony) | – (wycofany) | sam: zdegenerowane progi; uśredniony: ostrzeżenia na Twojej skrzynce 11,5% → 49,5% – **gorzej, usunięty** |

### Ścieżka maila w aplikacji
```
.eml → src/prepare.py (prepare_emails: parsowanie + to samo czyszczenie co trening)
     → src/decision.py (load_bundle + classify(bundle, wiersze, trusted=TrustedSenders.load(...)))
     → spam / warning / ok  (+ powody: załączniki, Lista CERT, zaufany nadawca)
```
Wynik końcowy liczy zawsze `src/scoring.py: final_scores` (model → zaufani nadawcy → reguły załączników → Lista CERT).

### Pętla zwrotna (oznaczenia użytkowników)
```
.venv/Scripts/python src/feedback.py add --user U --label ham|phishing pliki.eml   # "to nie phishing" / "to phishing"
.venv/Scripts/python src/feedback.py queue --user U katalog_eml                     # co warto oznaczyć (ostrzeżenia, maile przy progach)
.venv/Scripts/python src/feedback.py build                                          # -> data/processed/fb_U_*.csv
python -I src/clean_dataset.py
.venv/Scripts/python src/tune.py --threshold-only
.venv/Scripts/python src/train_baseline.py [--client U]                            # --client: model klienta, jego oznaczenia ×5
.venv/Scripts/python src/build_trusted.py --source U                               # lista zaufanych nadawców klienta
```
Oznaczenia trafiają do `data/feedback/U/` (poza gitem). W treningu mają wagę ×3, a oznaczenia
klienta trenowanego z `--client` – ×5.

## Aplikacja: filtr skrzynki (IMAP)

`app/` - filtr działający na prawdziwej skrzynce: **Gmail, WP, Onet, Interia, o2, Yahoo, iCloud**
(IMAP; Outlook/Microsoft 365 wymaga OAuth i nie jest jeszcze obsługiwany).

| decyzja | co robi aplikacja |
|---|---|
| `spam` | przenosi mail do folderu spam |
| `warning` | Gmail: etykieta **„Możliwy phishing”**; inne poczty: **flaga/gwiazdka**; mail zostaje w skrzynce |
| `ok` | nic |

Maile nigdy nie są usuwane ani oznaczane jako przeczytane. Stare maile (sprzed `init`) nie są oceniane.

### Uruchomienie
```
copy app\config.example.toml app\config.toml        # uzupełnij adres i provider
.venv\Scripts\python -m app set-password moje         # hasło do Menedżera poświadczeń Windows
.venv\Scripts\python -m app init moje                 # foldery na oznaczenia + lista zaufanych nadawców
.venv\Scripts\python -m app run --dry-run             # pierwszy dzień: tylko log, nic nie przenosi
.venv\Scripts\python -m app run                       # właściwe filtrowanie (pętla co 60 s)
.venv\Scripts\python -m app status
.venv\Scripts\python -m app demo                      # pokaz na lokalnych plikach, bez dostępu do poczty
```
Gmail: wymaga weryfikacji dwuetapowej i **hasła do aplikacji**. WP/Onet/Interia/o2: najpierw włącz dostęp IMAP
w ustawieniach poczty.

### Uczenie się na poczcie klienta
| co robi użytkownik | co zapisuje aplikacja |
|---|---|
| przeciąga mail do **„Phishing - zgłoś”** | oznaczenie *phishing*, nadawca nigdy nie będzie zaufany, mail trafia do spamu |
| przeciąga mail do **„Phishing - to bezpieczne”** | oznaczenie *bezpieczny*, nadawca zaufany, ostrzeżenie zdjęte, mail wraca do skrzynki |
| wyjmuje ze spamu mail przeniesiony przez filtr („To nie spam”) | oznaczenie *bezpieczny*, nadawca zaufany |
| dostaje zwykłe maile (decyzja `ok`, niski wynik) | nadawca buduje historię → po 2 mailach (z DKIM/SPF) zaufany |

Po **15 nowych oznaczeniach** (nie częściej niż co 24 h; `app/config.toml`) aplikacja sama douczy model
klienta (`models/client_<konto>.joblib`, oznaczenia klienta ×5). **Nowy model zostaje tylko wtedy, gdy na teście
nie jest gorszy** (bezpieczne→spam +0,5 pp, phishing→spam −2 pp, CERT bez reakcji +1 mail - patrz `app/retrain.py`);
inaczej wraca poprzedni. Ręcznie: `python -m app retrain moje`.

Pliki prywatne (poza gitem): `app/config.toml`, `data/private/` (stan, log, lista zaufanych), `data/feedback/`.

## Panel graficzny

```
.venv\Scripts\python -m app gui          # otwiera http://127.0.0.1:8765 w przeglądarce
```

| zakładka | co widać i co można zmienić |
|---|---|
| **Pulpit** | stan filtra (uruchom / tryb próbny / zatrzymaj), statystyki kont, ostatnie decyzje, log, zadania w tle |
| **Konta** | dodawanie/edycja/usuwanie kont, hasła (Menedżer poświadczeń Windows), foldery, `init`, douczanie; ustawienia aplikacji |
| **Progi** | progi spam/ostrzeżenie z wynikami walidacji krzyżowej, ręczna zmiana (zapis do plików modeli), przeliczenie |
| **Reguły** | wagi i listy rozszerzeń załączników, zaufani nadawcy (progi, waga, usługi-przekaźniki), Lista CERT |
| **Model** | wszystkie parametry modelu, trening, pełne strojenie, przebudowa danych, pliki modeli, raport |
| **Uczenie** | wagi oznaczeń, kontrola jakości douczania, kiedy douczać, oznaczenia klientów |
| **Zaufani nadawcy** | lista adresów/domen/zablokowanych dla każdego konta, dodawanie i blokowanie |

- Ustawienia reguł i uczenia: `config/settings.json` (tylko zmiany względem domyślnych, `src/settings.py`).
  Działają od razu – także w uruchomionym filtrze. Konta i ustawienia aplikacji wymagają ponownego uruchomienia filtra.
- Progi zawsze mieszkają w plikach modeli; panel zapisuje ręczne progi do każdego pliku modelu.
- Panel działa tylko na 127.0.0.1 i wymaga losowego tokenu (ochrona przed innymi stronami w przeglądarce).

## Strażnik Poczty – aplikacja na komputer

Nowa aplikacja (`desktop/`) z kreatorem pierwszego uruchomienia. Uruchomienie: dwuklik **`Straznik Poczty.bat`**
(albo `.venv\Scripts\python -m desktop`). Dane aplikacji: `%APPDATA%\StraznikPoczty` (konto, modele, stan, oznaczenia).

**Silnik oceny – do wyboru:**
- **Mój model ML** – pobierany z katalogu modeli (`catalog.json`, sumy SHA-256). Dwa warianty: lekki (bez PyTorcha)
  i pełny (e5). Modele publiczne trenuje `src/export_public_model.py` – **bez maili właściciela** (sprawdzane
  automatycznie). Źródło katalogu: na razie folder `dist_models/`; później wystarczy podać adres URL (GitHub/S3).
- **Model AI** – Claude, Gemini, ChatGPT (klucz API w Menedżerze poświadczeń) albo lokalna Ollama.
  Mail jest anonimizowany (imię, adres, telefony, PESEL, numery kont) i przekazywany jako dane – polecenia
  zawarte w mailu są ignorowane, a reguły (załączniki, Lista CERT) działają niezależnie od oceny AI.
  **Progi dla modelu AI wyznacza kalibracja** (120 oznaczonych maili, ta sama metoda co dla ML) – bez kalibracji
  silnik AI się nie uruchomi. Gdy AI nie oceni maila, mail dostaje ostrzeżenie.

**Uczenie na poczcie klienta:** foldery „Phishing - zgłoś” / „Phishing - to bezpieczne” i wyjęcie ze spamu.
Model ML douczany lokalnie (dane publiczne pobrane z modelem + oznaczenia) z kontrolą jakości (model „przed”
i „po” na tych samych danych; gorszy jest odrzucany). Model AI – ponowna kalibracja progów z oznaczeniami.

**Zasobnik i start z Windowsem:** ikona w zasobniku (menu: Otwórz, stan ochrony, Włącz/Wyłącz ochronę,
„Uruchamiaj z Windowsem”, Zakończ). Zamknięcie okna chowa aplikację do zasobnika, a ochrona działa dalej.
Program kończy się dopiero przez „Zakończ”. Start z Windowsem to wartość `StraznikPoczty` w
`HKCU\...\CurrentVersion\Run` z parametrem `--minimized` (bez okna). Włącza się ją w zakładce Ustawienia,
w menu ikony albo przy instalacji. Jeśli ochrona była włączona przy zamknięciu, po starcie wraca sama.

**Model pełny (e5) w zainstalowanej aplikacji:** instalator nie zawiera PyTorcha (kilka GB). Aplikacja korzysta
z PyTorcha z istniejącego środowiska Pythona (`src/extras.py`). Kolejność źródeł: ścieżka w Ustawieniach,
zmienna `PHISHING_EXTRAS`, a na końcu `.venv` z komputera, na którym zbudowano instalator (`build_info.json`).
Warunek: ta sama wersja Pythona (np. 3.12). Zewnętrzne `site-packages` jest dopisywane na końcu `sys.path`, więc
spakowane biblioteki mają pierwszeństwo, a brakujące podmoduły (np. `tqdm.auto`) są dobierane z zewnątrz.
Dlatego instalator pakuje całą bibliotekę standardową. Stan widać w logu
(`Komponenty dodatkowe (PyTorch): dostępne…`) i w Ustawieniach. Po starcie aplikacja ocenia jeden mail próbny,
więc embeddingi są wczytane, zanim przyjdzie pierwsza wiadomość.

Pliki: `desktop/` (okno, serwer, zasobnik `tray.py`, filtr w tle, uczenie, katalog), `src/engines.py` (silniki), `src/llm_providers.py`
(dostawcy AI), `src/paths.py` (folder danych), `src/export_public_model.py` (modele publiczne).

### Instalator (Windows)

```
.venv\Scripts\python src\export_public_model.py   # (gdy zmienił się model) katalog dist_models/
.venv\Scripts\python installer\build.py           # -> build\installer\StraznikPoczty-Setup-1.0.3.exe
```
`installer/build.py`: ikona i grafiki kreatora (`installer/make_wizard_images.py`, ciemny styl w kolorach aplikacji) → PyInstaller (`installer/straznik.spec`, wersja lekka bez PyTorcha, z katalogiem
modeli w środku – działa bez internetu) → Inno Setup (`installer/straznik.iss`).
Instalacja bez uprawnień administratora do `%LOCALAPPDATA%\Programs\StraznikPoczty`, skróty w menu Start
(i opcjonalnie na pulpicie oraz start z Windowsem), deinstalacja w „Aplikacjach” (usuwa też wpis autostartu).
**Aktualizacja:** nowy instalator sam zamyka działającą aplikację i po cichu odinstalowuje poprzednią wersję
(czeka, aż deinstalator naprawdę skończy). Dopiero potem instaluje nową. Włączony wcześniej autostart jest przywracany.
Dane w `%APPDATA%\StraznikPoczty` zostają.
Instalator nie jest podpisany cyfrowo: Windows SmartScreen pokaże ostrzeżenie („Więcej informacji → Uruchom mimo to”).
Wymaga Inno Setup 6 (`winget install JRSoftware.InnoSetup`). Wersję zmienia się w `installer/straznik.iss`
i `installer/version_info.txt`.
