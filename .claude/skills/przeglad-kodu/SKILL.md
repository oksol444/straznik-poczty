---
name: przeglad-kodu
description: Przegląd zmian w projekcie Strażnik Poczty (phishing-detector) pod kątem błędów i zasad projektu - progi decyzji, bezpieczeństwo IMAP, zaufani nadawcy, prywatność, działanie w .exe, teksty dla klienta. Użyj, gdy użytkownik prosi o przegląd kodu, review, sprawdzenie zmian albo przed budową instalatora.
---

# Przegląd kodu - Strażnik Poczty

Przegląd dotyczy zmian (domyślnie `git diff HEAD` plus nieśledzone pliki; jeśli użytkownik poda plik, gałąź albo commit - tego zakresu). Nie poprawiaj kodu w trakcie przeglądu, chyba że użytkownik o to poprosi.

## Kroki

1. Ustal zakres: `git status --short`, `git diff HEAD --stat`, potem pełny diff zmienionych plików.
2. Przeczytaj zmienione fragmenty z kontekstem (całe funkcje, nie tylko linie diffu).
3. Sprawdź każdy punkt z listy poniżej, który dotyczy zmienionych plików.
4. Każde podejrzenie zweryfikuj: znajdź miejsce w kodzie, opisz konkretny scenariusz (dane wejściowe -> zły skutek). Jeśli się da, potwierdź krótkim testem w scratchpadzie (`.venv\Scripts\python -I`), bez łączenia z prawdziwą pocztą i bez płatnych API.
5. Uruchom testy: `.venv\Scripts\python -m pytest -q tests` (jeśli zmiany dotyczą src/, app/ albo desktop/).
6. Zgłoś wyniki (format na końcu).

## Lista kontrolna projektu

**Decyzje (zasada dwóch progów)**
- Decyzja spam/ostrzeżenie/ok zapada wyłącznie przez `src/decision.py` (`decide`, `classify`) albo `src/engines.py`, z progów zapisanych w pliku modelu lub silnika. Żadnych progów wpisanych w kod (np. `0.5`, `> 0.8`) w ścieżce aplikacji.
- Brak progów musi kończyć się `ThresholdError`, nie wartością domyślną.
- Nowe maile przechodzą przez `src/prepare.py` - tą samą drogą co dane treningowe.
- Nowe parametry do strojenia trafiają do `src/settings.py` (z opisem) i do panelu, nie jako stałe w kodzie.

**IMAP i poczta klienta** (`app/mailbox.py`, `app/filter.py`)
- Połączenie TLS z weryfikacją certyfikatu (`ssl.create_default_context()`), z limitem czasu.
- Maile są tylko przenoszone lub oznaczane - nigdy trwale usuwane. Żadnego `expunge()` bez UIDPLUS (`UID EXPUNGE` tylko dla własnych UID).
- Treść pobierana przez `BODY.PEEK` (mail nie staje się przeczytany).
- Błąd jednego maila nie blokuje kolejki; błąd jednego konta nie kasuje błędu innego.
- Message-ID i nazwy folderów spoza ASCII nie wywracają cyklu.
- Mail ponownie widziany w skrzynce nie jest automatycznie uznawany za "wyjęty ze spamu", jeśli nadal leży w spamie.

**Zaufani nadawcy** (`src/trusted_senders.py`, `src/email_features.py`, `src/scoring.py`)
- Wynik uwierzytelnienia tylko z `Authentication-Results` serwera skrzynki; nagłówki, które może dopisać nadawca (np. `X-Spam-Status`), nie dają zaufania.
- Zaufanie nie obniża wyniku, gdy działają mocne sygnały (lista CERT, ryzykowny załącznik, podróbka marki).
- Usługi-przekaźniki nigdy nie są zaufane.

**Prywatność i dane**
- Hasła i klucze API tylko w keyring - nigdy w plikach, logach ani komunikatach błędów.
- W logach nie ma tematów ani treści maili; nowe dane osobowe mają określony czas przechowywania.
- Model publiczny (`src/export_public_model.py`, `dist_models/`) nie zawiera maili właściciela (`moje`) ani oznaczeń (`fb_*`).
- Silnik AI dostaje tylko widok z `llm_view` (anonimizacja); treść maila nie może zamknąć znacznika `<email>`.

**Pliki, modele, lokalny serwer**
- Nazwy plików z katalogu modeli, nazwy kont i dane z API nie pozwalają wyjść poza folder (`..`, ścieżki bezwzględne).
- Modele `.joblib` (pickle) tylko z zaufanego źródła; nowe źródła - https i weryfikacja.
- Zapis JSON-ów stanu atomowo (`.tmp` + `os.replace`).
- Endpointy `/api/*` wymagają `X-Token`; nowe endpointy sprawdzają dane wejściowe.

**Aplikacja .exe** (`installer/straznik.spec`, `src/paths.py`)
- Kod działa także spakowany: bez uruchamiania skryptów przez `sys.executable`, zasoby przez `paths.PROJECT`, dane przez `paths.HOME`.
- Nowe moduły i pliki statyczne są dodane do speca; do buildu nie trafiają ścieżki ani dane dewelopera.

**Interfejs i teksty dla klienta** (`desktop/static/index.html`, `installer/straznik.iss`)
- Teksty po polsku, bez żargonu (próg, silnik, joblib, site-packages) w widoku podstawowym; błędy mówią, co zrobić.
- Dane z maili wstawiane do HTML przez `esc()`; żadnych danych w `onclick="...'${x}'..."`.
- Stany: ładowanie, pusty, błąd. Elementy klikalne obsługiwane klawiaturą, kontrast tekstu co najmniej 4,5:1.
- Bez śladów AI w kodzie i komentarzach (komentarze krótkie, tylko tam, gdzie nie widać "dlaczego").

## Format wyniku

Po polsku, od najpoważniejszych:

- **Krytyczne** - utrata maili, wyciek hasła lub treści, złamanie zasady dwóch progów, wykonanie obcego kodu.
- **Ważne** - błędne decyzje, ciche awarie ochrony, brak działania w .exe.
- **Drobne** - teksty, styl, porządki.

Każda uwaga: `plik:linia`, co jest nie tak, konkretny scenariusz, propozycja poprawki. Osobno wypisz rzeczy niepewne. Na końcu: wynik testów i jedno zdanie, czy zmiana nadaje się do budowy instalatora.
