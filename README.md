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
| 30 prawdziwych maili phishingowych opisanych przez CERT Polska w 2026, nigdy nieużytych w treningu | 26 w spamie, 4 z ostrzeżeniem, 0 przepuszczonych |
| bezpieczne maile ze zbioru testowego | 0% w spamie, 5,6% z ostrzeżeniem |
| **ograniczenie:** źródło maili, którego model nie widział (PhishPLENS) | F1 spada do ok. 0,80 |
| **ograniczenie:** prawdziwa skrzynka, której model nie znał | 2,2% bezpiecznych maili w spamie, 11,5% z ostrzeżeniem |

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

## Bezpieczeństwo i prywatność

- Zanim mail trafi do zewnętrznego modelu językowego, aplikacja ukrywa telefony, numery kont, PESEL i adresy e-mail inne niż adres nadawcy. Usuwa też parametry z linków.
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
