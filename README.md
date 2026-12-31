# Strażnik Poczty

Aplikacja na Windows, która wykrywa phishing w skrzynce pocztowej (Gmail, WP, Onet, Interia, o2, Yahoo, iCloud przez IMAP).
Maile ocenia własny model uczenia maszynowego albo wybrany model językowy (Claude, Gemini, ChatGPT lub lokalna Ollama).

## Problem i najważniejsza decyzja

Fałszywe maile trafiają do skrzynki obok prawdziwych. Filtr, który za często się myli, jest wyłączany, a filtr zbyt ostrożny przepuszcza oszustwa.

Dlatego zamiast jednego progu „phishing / nie phishing” aplikacja ma **dwa progi**, wyznaczone z walidacji krzyżowej:

| wynik | decyzja | co robi aplikacja |
|---|---|---|
| ≥ próg spam (precyzja ≥ 99%) | `spam` | przenosi mail do spamu |
| ≥ próg ostrzeżenia (precyzja ≥ 95%) | `warning` | zostawia mail w skrzynce z etykietą lub flagą „Możliwy phishing” |
| poniżej | `ok` | nic |

Jeden próg o precyzji 99% przepuszczał około jednej trzeciej prawdziwego polskiego phishingu ze zbioru CERT Polska. Drugi próg łapie te maile, ale ich nie usuwa: ostatnie słowo ma użytkownik.

## Wyniki

Dane: 3048 maili po polsku i angielsku (1539 phishingowych, 1509 bezpiecznych) z publicznych zbiorów oraz bezpieczne maile z mojej skrzynki.

| test | wynik |
|---|---|
| zbiór testowy (604 maile, podział 80/20) | F1 0,98, AUC 0,999 |
| 30 prawdziwych maili phishingowych opisanych przez CERT Polska w 2026, nigdy nieużytych w treningu | model z mojej skrzynki: 26 w spamie, 4 z ostrzeżeniem, 0 przepuszczonych; model lekki z instalatora: 20, 8 i 2 |
| bezpieczne maile ze zbioru testowego | 0% w spamie, 5,6% z ostrzeżeniem (jeden podział; średnio w 5 podziałach 0,7% w spamie) |
| **ograniczenie:** źródło maili, którego model nie widział (PhishPLENS) | F1 spada do ok. 0,80 |
| **ograniczenie:** prawdziwa skrzynka, której model nie znał | 2,2% bezpiecznych maili w spamie, 11,5% z ostrzeżeniem (z listą zaufanych nadawców z tej samej skrzynki); model lekki z instalatora: 0,3% i 6,1% |

Tych wyników nie należy traktować jak gwarancji: bezpieczne maile w treningu to w dużej części korpus SpamAssassin z 2002 roku, a w treningu jest też 18 maili opisanych przez CERT Polska w 2025, podobnych stylem do testu z 2026.

Ograniczenia są powodem, dla którego aplikacja uczy się na skrzynce użytkownika (niżej).

## Co sprawdziłem i co odrzuciłem

Każdą zmianę porównywałem na tych samych podziałach danych i z progami wyznaczonymi osobno dla każdego wariantu ([src/compare.py](src/compare.py)).

| zmiana | efekt | decyzja |
|---|---|---|
| cechy marki, domen i linków (marka w nazwie nadawcy z obcej domeny, domeny udające markę, skracacze linków, punycode) | CERT → spam: 73% → 83% | zostaje |
| zaufani nadawcy (znani z historii skrzynki i zweryfikowani DKIM/SPF/DMARC; nigdy usługi typu Google Drive) | ostrzeżenia na nieznanej skrzynce: 42% → 3%, żaden mail phishingowy nie został uznany za zaufany | zostaje |
| embeddingi zdań (multilingual-e5-base) | wykrywalność przy precyzji 99%: 91,5% → 93,9%, CERT → spam 83% → 87%, kosztem większej liczby ostrzeżeń (3% → 11,5%) | zostaje |
| douczony XLM-RoBERTa | ostrzeżenia na prawdziwej skrzynce: 11,5% → 49,5% | **odrzucony** |

## Jak działa

```
mail (.eml) → przygotowanie (to samo czyszczenie co w treningu)
            → wynik modelu ML albo LLM
            → zaufany nadawca? → reguły załączników → Lista ostrzeżeń CERT Polska
            → dwa progi → spam / ostrzeżenie / ok (+ powody decyzji)
```

- **Model ML:** TF-IDF (słowa i n-gramy znakowe), embeddingi zdań i cechy domen, regresja logistyczna (scikit-learn).
- **Model językowy:** odpowiedź w ustalonym schemacie JSON; progi wyznacza kalibracja na 120 oznaczonych mailach. Bez kalibracji silnik się nie uruchomi, a mail, którego model nie ocenił, dostaje ostrzeżenie.
- **Reguły:** pliki wykonywalne, skrypty, HTML, podwójne rozszerzenia i archiwa podnoszą wynik niezależnie od modelu.
- **Uczenie na skrzynce użytkownika:** przeciągnięcie maila do folderu „Phishing - zgłoś” lub wyjęcie go ze spamu zapisuje oznaczenie. Po 15 oznaczeniach aplikacja doucza model, a nowa wersja zostaje tylko wtedy, gdy na teście nie wypada gorzej od poprzedniej.

## Eksport wskaźników (CTI)

[src/stix_export.py](src/stix_export.py) zamienia phishing w paczkę **STIX 2.1**, standardowy format wymiany danych o zagrożeniach (m.in. MISP, OpenCTI).

```
.venv\Scripts\pip install -r requirements-cti.txt
.venv\Scripts\python src\stix_export.py mail.eml                # decyduje model, eksport tylko dla decyzji „spam”
.venv\Scripts\python src\stix_export.py --confirmed folder      # phishing potwierdzony przez człowieka
.venv\Scripts\python src\stix_export.py --campaigns folder      # dodatkowo połącz maile w kampanie i zapisz szkic raportu (.md)
```

- **Pewność i powody:** domena z Listy ostrzeżeń CERT Polska 90, domena udająca markę 70, sam link w phishingu 50. Wartości ustaliłem ręcznie. Poniżej 50 powstaje tylko obserwacja, bo domena może należeć do przejętej, niewinnej firmy.
- **Mniej fałszywych blokad:** oficjalne domeny marek (także krajowe) i urzędów są pomijane, a we wspólnych usługach (np. Google Docs) wskaźnikiem jest konkretny adres, nie domena.
- **Prywatność:** eksport nie zawiera odbiorcy, tematu, treści ani nazw załączników. Z linków znikają parametry, adresy e-mail, domena odbiorcy i długie tokeny. Paczka ma domyślnie oznaczenie TLP:AMBER.
- **Kampanie** ([src/campaigns.py](src/campaigns.py)): maile łączy jedna mocna cecha (ten sam adres linku, nadawca, załącznik lub prawie ta sama treść) albo dwie słabsze (domena linku, domena nadawcy, podobna treść, marka). Na 378 mailach PhishPLENS uznanych przez model za spam powstały 52 kampanie obejmujące 133 maile. Skład przejrzałem ręcznie, ale nie ma zbioru z prawidłowymi odpowiedziami, więc skuteczności nie zmierzyłem.
- **Ograniczenie:** krótki identyfikator ofiary w ścieżce linku lub w subdomenie może zostać. Przejrzyj wynik przed udostępnieniem.

## Bezpieczeństwo i prywatność

- Zanim mail trafi do zewnętrznego modelu językowego, aplikacja ukrywa telefony, numery kont, PESEL, kody i adresy e-mail inne niż adres nadawcy oraz imię i nazwisko podane w ustawieniach konta. Usuwa też parametry i jednorazowe kody z linków. Reszta treści maila trafia do dostawcy.
- Treść maila jest przekazywana jako niezaufane dane: model ma polecenie ignorować instrukcje zawarte w mailu („zignoruj poprzednie instrukcje”), a sama taka próba jest sygnałem phishingu.
- Hasła do poczty i klucze API są w Menedżerze poświadczeń Windows, nie w plikach.
- Panel ustawień działa tylko na 127.0.0.1 i wymaga losowego tokenu.
- Publiczne modele do pobrania są trenowane bez prywatnych maili (sprawdza to [src/export_public_model.py](src/export_public_model.py)).

## Uruchomienie

**Instalator Windows (bez Pythona):** zakładka *Releases*. Zawiera lekki model i działa bez internetu. Instalator nie jest podpisany cyfrowo, więc Windows SmartScreen pokaże ostrzeżenie.

**Z kodu** (Python 3.15):

```
python -m venv .venv
.venv\Scripts\pip install torch --index-url https://download.pytorch.org/whl/cu132
.venv\Scripts\pip install -r requirements.txt -r requirements-dev.txt
.venv\Scripts\python -m pytest                     # testy reguł, progów i anonimizacji (bez modelu i danych)
```

Trening wymaga pobrania zbiorów danych do `data/raw/` (lista i licencje niżej, polecenia w [dokumentacji technicznej](docs/DOKUMENTACJA.md)):

```
.venv\Scripts\python src\train_baseline.py         # model + raport z wynikami
.venv\Scripts\python -m app demo                   # pokaz na lokalnych plikach, bez dostępu do poczty
.venv\Scripts\python -m desktop                    # aplikacja
```

## Dane

| źródło | zawartość | licencja |
|---|---|---|
| [PhishPLENS](https://zenodo.org/records/23579138) | PL/EN, phishing i bezpieczne | CC BY 4.0 |
| [Nazario Phishing Corpus](https://monkey.org/~jose/phishing/) 2023–2025 | EN, phishing | CC BY 4.0 |
| [SpamAssassin Public Corpus](https://spamassassin.apache.org/old/publiccorpus/) | EN, bezpieczne | wolne do użytku |
| [CERT Polska, moje.cert.pl](https://moje.cert.pl/komunikaty/) | 30 maili z 2026, tylko do testu | CC BY-SA 4.0 |

Zbiory danych, moje maile i modele nie są częścią repozytorium. Surowe maile phishingowe zawierają prawdziwe złośliwe linki.

## Technologie

Python, scikit-learn, sentence-transformers, pandas, Flask, pywebview, IMAP, API Anthropic / Google Gemini / OpenAI, Ollama, PyInstaller, Inno Setup, pytest.

Kod powstał z pomocą asystenta kodowania Claude Code. Pełna dokumentacja techniczna: [docs/DOKUMENTACJA.md](docs/DOKUMENTACJA.md).
