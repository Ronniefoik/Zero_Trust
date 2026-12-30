# Zero Trust dla aplikacji hybrydowej

## Cel i zakres projektu

**Temat:** Zero Trust dla hybrydowej aplikacji biznesowej.

**Problem i cel:** zapewnienie bezpiecznego dostępu użytkowników do usługi rozproszonej między siecią lokalną a chmurą.

**Architektura referencyjna:** klient → brama tożsamości/OIDC → reverse proxy → aplikacja → API lokalne → telemetria.

**Minimalny działający prototyp (MVP):**

- Dwie role użytkowników.
- Uwierzytelnienie użytkowników i autoryzacja dostępu do API.
- Bezpieczne kanały komunikacji.
- Centralne logowanie zdarzeń.
- Demonstracja odmowy dostępu.

**Wymagania bezpieczeństwa:** zasada najmniejszych uprawnień (least privilege), segmentacja, bezpieczna obsługa sekretów oraz kontrola sesji i logów. Uwierzytelnianie wieloskładnikowe (MFA) należy zastosować, jeśli pozwala na to środowisko.

**Zastosowanie AI/ML:** analiza nietypowych prób logowania lub korelacja sekwencji zdarzeń z wykorzystaniem uczenia maszynowego. Prototyp zawiera reguły oraz model Gaussian Naive Bayes uczony na danych syntetycznych; ocena na reprezentatywnych danych pozostaje zadaniem zespołu.

**Kryteria odbioru:** działający system, scenariusze pozytywne i negatywne dostępu, alert dotyczący logowania oraz dowody wykonanych testów.

## Przyjęty wariant realizacji

Zatwierdzony minimalny działający prototyp (MVP) to **panel bezpieczeństwa** z **uwierzytelnianiem przez Keycloak**, **API opartym na FastAPI**, dwiema rolami oraz centralną telemetrią z wykrywaniem anomalii przez reguły i model ML. Pierwszy etap obejmuje uruchomienie **lokalnie w Dockerze**; rzeczywiste połączenie chmury z siecią lokalną pozostaje kolejnym etapem.

- [Architektura, granice zaufania, kontrakty i kryteria odbioru](M2-architektura-i-ryzyka.md)
- [Instrukcja API i integracji interfejsu](READMEAPI.md)
- [Uruchomienie Dockera, sekrety i telemetria](security-telemetry/README.md)

## Jak działa architektura?

Projekt realizuje podejście **Zero Trust**: samo zalogowanie lub dostęp do sieci nie daje automatycznie dostępu do wszystkich danych. Kolejne usługi sprawdzają tożsamość użytkownika, jego uprawnienia oraz bezpieczeństwo połączenia.

```mermaid
flowchart LR
    U[Przeglądarka] --> N[Nginx: brama HTTPS]
    N --> O[OAuth2-Proxy: logowanie i sesja]
    O <--> K[Keycloak: tożsamość i MFA]
    O <--> R[Redis: dane sesji i tokeny]
    N --> B[BFF: pośrednik interfejsu]
    B -->|JWT i mTLS| A[FastAPI: dane i uprawnienia]
    A --> D[Telemetria i alerty]
    K -. zdarzenia .-> C[Kolektor logów]
    C --> M[Reguły i analiza ML]
    M --> D
```

Schemat jest uproszczony: kolektor korzysta również z innych źródeł zdarzeń. Przykładowy przebieg żądania:

1. Użytkownik otwiera aplikację przez Nginx. Jeśli nie ma sesji, OAuth2-Proxy kieruje go do logowania w Keycloak.
2. Keycloak sprawdza hasło i kod TOTP z aplikacji uwierzytelniającej. Jest to **MFA**, czyli uwierzytelnianie wieloskładnikowe.
3. OAuth2-Proxy obsługuje sesję; jej dane i tokeny są przechowywane po stronie serwera w Redis. Przeglądarka otrzymuje identyfikator sesji.
4. Przeglądarka wysyła żądanie do BFF. BFF przekazuje je do FastAPI wraz z tokenem dostępu JWT, przez połączenie chronione mTLS.
5. FastAPI niezależnie weryfikuje token i uprawnienia użytkownika, a następnie zwraca dane albo odmawia dostępu.

Równolegle kolektor zbiera zdarzenia, np. logowania z Keycloak. Reguły i usługa analityczna przetwarzają je w celu wykrycia anomalii. Wyniki są udostępniane przez API.

### Elementy systemu

- **Keycloak** to serwer tożsamości: zarządza kontami, logowaniem, MFA i rolami oraz wydaje tokeny dostępu. Role aplikacji to `user` i `admin`; rola `admin` aplikacji nie daje automatycznie uprawnień administratora Keycloak.
- **Nginx** jest serwerem i *reverse proxy*: przyjmuje żądania HTTPS i kieruje je do właściwych usług. Na hoście udostępniona jest tylko brama, na adresie lokalnym.
- **OAuth2-Proxy** obsługuje logowanie i sesję przeglądarki we współpracy z Keycloak. Wykorzystuje OpenID Connect (OIDC), protokół pozwalający aplikacji korzystać z zewnętrznego dostawcy tożsamości.
- **Redis** przechowuje po stronie serwera dane sesji i tokeny, dzięki czemu przeglądarka nie musi przechowywać tokenu dostępu do API.
- **BFF** (*Backend for Frontend*) to backend przygotowany na potrzeby interfejsu. Pośredniczy między przeglądarką a API, obsługuje ochronę CSRF i przekazuje token dostępu do API. Kod: [zero_trust/bff.py](zero_trust/bff.py).
- **FastAPI** to framework Pythona do budowania API HTTP. W tym projekcie udostępnia dane i operacje panelu oraz sprawdza token i rolę użytkownika. Kod: [zero_trust/api.py](zero_trust/api.py).

Przykładowo obie role mogą odczytywać `/api/telemetry` i `/api/alerts`, ale potwierdzenie alertu przez `/api/alerts/{id}/ack` wymaga roli `admin`. Dostęp do części danych analitycznych jest również ograniczony do administratora.

### Mechanizmy bezpieczeństwa

**JWT** (*JSON Web Token*) to format tokenu zawierającego informacje wykorzystywane przez API, np. role i czas ważności. Keycloak wydaje podpisany token, który BFF przekazuje do FastAPI. API sprawdza m.in. podpis, czas ważności, wystawcę, odbiorcę (`audience`, tutaj `zero-trust-api`) i role. Podpis pozwala wykryć zmianę tokenu i zweryfikować jego pochodzenie, ale nie szyfruje jego zawartości.

**mTLS** (*mutual TLS*) zabezpiecza połączenie BFF z API. Obie strony przedstawiają certyfikaty i weryfikują się wzajemnie. mTLS odpowiada na pytanie, czy połączenie pochodzi od usługi z zaufanym certyfikatem; JWT pozwala API ustalić, w czyim imieniu wykonywane jest żądanie i jakie ten użytkownik ma uprawnienia.

**CSRF** (*Cross-Site Request Forgery*) to atak, w którym obca strona nakłania przeglądarkę zalogowanego użytkownika do wysłania niechcianego żądania. Ponieważ przeglądarka może automatycznie dołączyć ciasteczko sesyjne, operacje zmieniające stan wymagają dodatkowego tokenu CSRF. Interfejs pobiera go przez `/session` i przekazuje w nagłówku `X-CSRF-Token`.

Przy potwierdzaniu alertu warstwy współpracują: Keycloak uwierzytelnia użytkownika, BFF sprawdza sesję i CSRF, mTLS zabezpiecza komunikację usług, a FastAPI weryfikuje JWT i wymaga roli `admin`. Telemetria pomaga dodatkowo wykrywać podejrzane zdarzenia, np. serię nieudanych logowań.

## Aktualny stan implementacji

Repozytorium zawiera konfigurację domeny tożsamości Keycloak (realm) i MFA, Nginx z OAuth2-Proxy, serwerowy pośrednik BFF z ochroną CSRF oraz zintegrowanym polskojęzycznym panelem bezpieczeństwa Web UI (`zero_trust/static/`), usługę FastAPI weryfikującą JWT, konfigurację prywatnego połączenia mTLS, zbieranie logów audytowych, alerty regułowe i usługę analityki ML. Niezależna demonstracja w Pythonie pozostaje dostępna osobno.

Panel Web UI jest serwowany bezpośrednio z BFF w modelu *same-origin* z restrykcyjną polityką `Content-Security-Policy`, przechowuje token CSRF wyłącznie w pamięci RAM JavaScriptu i prezentuje widoki dla obu ról (`user` i `admin`), wizualną demonstrację odmowy dostępu `403`, centralne alerty z kolektora oraz metryki modelu ML. API korzysta z syntetycznej telemetrii i stałego alertu operacyjnego `ALT-001`; potwierdzenie alertu resetuje się po restarcie. Test integracyjny w tymczasowym środowisku Docker potwierdził rzeczywiste logowanie Keycloak z TOTP, działanie API dla obu ról, ochronę CSRF, mTLS i wylogowanie — zobacz [wyniki walidacji](VALIDATION.md) oraz [raport M4](VALIDATION-M4.md). Pozostaje końcowy odbiór we wspólnym środowisku zespołu. Gaussian Naive Bayes jest trenowany przy starcie analityki na wersjonowanych danych syntetycznych; jego metryki nie określają skuteczności produkcyjnej.

## Telemetria, analityka ML i alerty — M4

Wyniki testów integracji: [raport walidacji M4](VALIDATION-M4.md).

Z paczki `ZeroTrustLocalAPI` przeniesiono algorytm Gaussian Naive Bayes, dane demonstracyjne i funkcje analityczne. Keycloak, Nginx, OAuth2-Proxy, Redis, BFF, FastAPI, JWT, mTLS i dotychczasowe sieci pozostają podstawą systemu. Nadal działa jeden centralny kolektor Node.js/SQLite.

Przepływ: **Keycloak → kolektor → analiza regułowa i usługa `analytics` → FastAPI → BFF → interfejs**. Usługa `analytics` odczytuje bazę kolektora tylko do odczytu; alerty ML i postęp zapisuje w osobnym trwałym wolumenie. FastAPI ma wyłącznie odczyt obu baz. Żadna nowa usługa nie publikuje portu na hoście.

### Jak działa model wykrywania anomalii?

Model **Gaussian Naive Bayes** pomaga wskazać podejrzane próby logowania. Jest klasyfikatorem: uczy się na oznaczonych przykładach dwóch klas, a następnie ocenia nowe zdarzenia. „Gaussian” oznacza, że model opisuje rozkład wartości cech w każdej klasie za pomocą rozkładu normalnego. „Naive” oznacza uproszczone założenie, że cechy są od siebie niezależne przy danej klasie.

Przy starcie usługi model uczy się na wersjonowanych, syntetycznych danych treningowych. Osobny zbiór walidacyjny służy do obliczenia metryk. Dla każdego analizowanego błędnego logowania dostawcy tożsamości usługa wyznacza trzy cechy:

1. Liczbę błędnych prób z danego adresu IP w oknie 60 sekund.
2. Liczbę różnych rozpoznanych użytkowników, których dotyczą te próby.
3. Informację, czy zdarzenie wystąpiło poza godzinami 06:00–22:00 UTC.

Na przykład seria błędnych logowań z jednego IP na kilka kont w nocy może uzyskać wyższy wynik niż pojedyncza pomyłka. Model porównuje cechy z tym, czego nauczył się dla obu klas, i zwraca wynik dla klasy anomalii. Jeśli wynik osiągnie skonfigurowany próg, usługa zapisuje alert ML wraz z cechami i wersją modelu. Administrator może odczytać alerty przez `/api/security-alerts`, a metryki przez `/api/metrics`.

**Ograniczenia:** dane treningowe i walidacyjne są syntetyczne. Wynik modelu nie jest skalibrowanym prawdopodobieństwem rzeczywistego ataku, a metryki na tych danych nie potwierdzają skuteczności produkcyjnej. Alert jest sygnałem do analizy, a nie dowodem ataku. Kod modelu znajduje się w [zero_trust/analytics.py](zero_trust/analytics.py), a przetwarzania zdarzeń w [zero_trust/analytics_worker.py](zero_trust/analytics_worker.py).

| Adres po zalogowaniu | Dostęp | Wynik |
|---|---|---|
| `https://id.localtest.me:8443/api/alerts` | `user`, `admin` | Dotychczasowy syntetyczny alert `ALT-001` |
| `https://id.localtest.me:8443/api/security-alerts` | Tylko `admin` | Do 100 najnowszych centralnych alertów regułowych i ML |
| `https://id.localtest.me:8443/api/metrics` | Tylko `admin` | Liczba zdarzeń i alertów, postęp analizy, próg i metryki modelu |

Identyfikatory centralnych alertów mają prefiksy `rule:` i `ml:`; te alerty są tylko do odczytu. Rola `user` otrzyma dla nowych endpointów 403. Gdy baza lub analityka nie są gotowe, administrator otrzyma 503. Brak aktualizacji analityki przez ponad 15 sekund również oznacza 503; licznik `pending_events` pokazuje zaległość odczytu.

Model analizuje wyłącznie błędne logowania IdP, aby nie liczyć wielokrotnie jednego żądania z kilku usług. Cechy to liczba błędów i różnych rozpoznanych użytkowników z jednego IP w 60 sekund oraz flaga czasu poza 06:00–22:00 UTC. Wykorzystywany jest czas zdarzenia. Wpisy bez poprawnego czasu źródłowego nie są punktowane przez ML, nawet jeśli kolektor nada im czas przyjęcia. Brak identyfikatora nie jest wspólnym użytkownikiem `null`; dostępna nazwa celu logowania jest pseudonimizowana. Udane logowanie nie usuwa wcześniejszych błędów z tego okna.

Próg działania i walidacji wynosi **0,65**. ML generuje sygnał, bez automatycznej blokady użytkowników. Wynik `score` nie jest skalibrowanym prawdopodobieństwem ataku. Alert ML dla tego samego IP jest tłumiony w przedziale 60 sekund; postęp i alert są zatwierdzane w jednej transakcji.

W paczce 11 z 12 przykładów walidacyjnych występowało również w treningu. Oryginał zachowano jako materiał porównawczy; bieżąca walidacja używa 12 nowych przykładów bez wspólnych wektorów cech z 20 przykładami treningowymi. To nadal małe, ręcznie przygotowane dane syntetyczne. Opis pochodzenia i ograniczeń: [dane ML](datasets/login-anomalies/v1/README.md).

Uruchomienie analityki następuje razem z pozostałymi usługami przez standardowe `up --build -d`. Ocena modelu i testy:

```sh
.venv/bin/python -m zero_trust.analytics
.venv/bin/python -m unittest -v
node --test security-telemetry/telemetry/collector.test.js
```

W Windows zamiast `.venv/bin/python` użyj `.\.venv\Scripts\python`. Node.js 24+ jest potrzebny jedynie do uruchamiania testów kolektora na hoście; sama usługa działa w obrazie Dockera.

Do testu całego przepływu **wyłącznie w świeżym, tymczasowym środowisku testowym**:

```sh
.venv/bin/python scripts/smoke_stack.py --secrets-directory "$ZT_SECRETS_DIR" --disposable-realm --check-analytics
```

Test konfiguruje TOTP dla kont demonstracyjnych, generuje pięć rzeczywistych błędów logowania w Keycloak, sprawdza centralne alerty oraz dostęp administratora i odmowę dla zwykłego użytkownika. Nie uruchamiaj go na istniejących kontach zespołu.

### Aktualizacja wcześniejszej bazy kolektora

Nowa instalacja nie wymaga migracji. Kolektor zapisuje pozycje odczytu plików razem ze zdarzeniami, więc zwykły restart nie odczytuje ponownie tych samych linii. Obsługuje niepełne linie, zmianę pliku oraz wykrywalne skrócenie i ponowny zapis. Nie jest to deduplikacja zdarzeń przesłanych ponownie przez zewnętrznego producenta.

Poniższe polecenia wymagają ustawionego `ZT_SECRETS_DIR` również dla `stop`. W nowym terminalu najpierw ustaw ścieżkę do **dotychczasowego** katalogu sekretów — zobacz [rozwiązywanie ostrzeżenia o zmiennej](#brak-zmiennej-zt_secrets_dir). Migracja jest potrzebna wyłącznie przy błędzie `CURSOR_MIGRATION_REQUIRED`, a nie przy samym ostrzeżeniu o zmiennej.

Jeżeli istniejąca baza zawiera zdarzenia, ale nie ma dawnych pozycji odczytu, kolektor zatrzyma się z `CURSOR_MIGRATION_REQUIRED`. Nie można automatycznie ustalić, które bajty starych logów zostały wcześniej przyjęte. Po potwierdzeniu, że potrzebne stare zdarzenia znajdują się w bazie, wykonaj:

```sh
docker compose -f security-telemetry/compose.yml stop gateway oauth bff api keycloak analytics telemetry
docker compose -f security-telemetry/compose.yml run --rm --no-deps telemetry node collector.js --baseline-cursors
docker compose -f security-telemetry/compose.yml up --build -d
```

Operacja zachowuje bazę i istniejące alerty, a pozycje ustawia na końcach obecnych plików. **Pominięte zostaną stare linie, które nie dotarły do bazy** — przed potwierdzeniem migracji zabezpiecz logi wymagające osobnego odtworzenia. Nie wykonuj tej operacji jako zwykłego sposobu restartowania kolektora.

Zmiana danych lub progu zmienia wersję modelu. Istniejący stan analityki wtedy wymaga świadomej migracji; usługa nie miesza wyników różnych wersji. Zatrzymaj analitykę, zabezpiecz jej dotychczasowy wolumen i skonfiguruj nowy wolumen `analytics_data` do ponownego przeliczenia zachowanej historii. Nie usuwaj wolumenów Keycloak ani kolektora. Logi i bazy SQLite muszą znajdować się na lokalnych wolumenach tego samego silnika Docker; ten mechanizm nie jest przeznaczony dla NFS ani oddzielnych hostów.

## Harmonogram spotkań i odbiorów

Harmonogram projektu „Bezpieczna Infrastruktura Hybrydowa z AI”, rok akademicki 2026/2027. Wymiar zajęć podano w godzinach dydaktycznych, zgodnie z harmonogramem prowadzącego.

| Data | Godzina | Godziny dydaktyczne | Temat | Odbiór |
|---|---|---:|---|---|
| 16.10.2026 | 19:15–20:45 | 2 | Kick-off i organizacja zespołów | **M1:** skład, role, karta pomysłu, repozytorium |
| 27.11.2026 | 18:30–20:45 | 3 | Przegląd architektury i ryzyka | **M2:** diagram, przepływ danych, model zagrożeń, backlog |
| 11.12.2026 | 17:45–20:45 | 4 | Infrastruktura i zabezpieczenia | **M3:** działające środowisko i pierwszy przepływ end-to-end |
| 12.12.2026 | 11:15–14:15 | 4 | Monitoring i integracja AI/ML | **M4:** działająca analityka, alert, metryki jakości |
| 15.01.2027 | 17:45–20:45 | 4 | Testy i odporność | **M5:** plan i dowody testów, lista poprawek |
| 16.01.2027 | 08:00–11:00 | 4 | Audyt techniczny — stacjonarnie, PN 4p | **M6:** odbiór prototypu, przegląd konfiguracji |
| 31.01.2027 | 08:00–11:00 | 4 | Obrony projektów | **M7:** finalne repozytorium, dokumentacja, prezentacja |

## Uruchomienie aplikacji krok po kroku

Wszystkie poniższe polecenia wykonuj w **głównym katalogu repozytorium**, tam gdzie znajdują się `README.md`, `requirements-dev.txt` i katalog `security-telemetry`. Uruchamiamy zintegrowany wariant Docker — skrypt `start_demo.ps1` służy do innej, niezależnej demonstracji.

### 1. Przygotuj narzędzia

Zainstaluj Python 3.14, Docker Desktop z Docker Compose oraz aplikację do kodów TOTP, np. używaną już przez Ciebie aplikację uwierzytelniającą. Uruchom Docker Desktop i poczekaj na gotowość silnika. Sprawdź:

```sh
docker info
docker compose version
```

Na macOS/Linux sprawdź `python3.14 --version`, a w Windows `py -3.14 --version`.

### 2. Przygotuj środowisko Pythona

**macOS/Linux:**

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
```

**Windows — PowerShell:**

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
```

Jeśli `.venv` już istnieje i korzysta z Pythona 3.14, wystarczy polecenie instalujące zależności. Nie trzeba aktywować środowiska — powyższe polecenia wskazują jego interpreter bezpośrednio.

### 3. Wygeneruj sekrety i certyfikaty — tylko przy pierwszym uruchomieniu

**macOS/Linux:**

```sh
.venv/bin/python scripts/setup_secrets.py --directory "$HOME/ZeroTrust-sekrety"
export ZT_SECRETS_DIR="$HOME/ZeroTrust-sekrety"
```

**Windows — PowerShell:**

```powershell
.\.venv\Scripts\python scripts\setup_secrets.py --directory "$HOME\ZeroTrust-sekrety"
$env:ZT_SECRETS_DIR = "$HOME/ZeroTrust-sekrety"
```

Skrypt tworzy hasła, klucze i certyfikaty poza repozytorium. Odmawia nadpisania istniejącego katalogu. Przy kolejnych uruchomieniach **nie generuj sekretów ponownie**: ustaw jedynie `ZT_SECRETS_DIR` na ten sam katalog. Zmienną trzeba ustawić ponownie w każdym nowym terminalu.

Jeżeli korzystasz z istniejących danych Keycloak, zachowaj odpowiadający im katalog sekretów. Nowy plik hasła nie zmienia hasła już zapisanego w Keycloak. Wcześniejsza, niekompletna konfiguracja wymaga migracji opisanej w [instrukcji integracji](security-telemetry/README.md).

### 4. Dodaj zaufanie do certyfikatu demonstracyjnego

W katalogu `ZeroTrust-sekrety` znajdziesz **`server-ca.crt`** — to certyfikat, który należy zaimportować jako zaufany urząd certyfikacji na komputerze demonstracyjnym.

- **macOS:** otwórz Dostęp do pęku kluczy, zaimportuj `server-ca.crt` do pęku logowania, otwórz jego właściwości i ustaw zaufanie dla SSL. Zamknij i ponownie otwórz przeglądarkę.
- **Windows:** uruchom `certmgr.msc`, przejdź do „Zaufane główne urzędy certyfikacji → Certyfikaty” i zaimportuj `server-ca.crt` dla bieżącego użytkownika. Uruchom ponownie przeglądarkę.
- **Linux:** zaimportuj `server-ca.crt` do magazynu zaufanych urzędów używanego przez Twoją przeglądarkę lub system; sposób zależy od dystrybucji i przeglądarki.

Importuj wyłącznie publiczny plik `.crt`, nie klucze `.key`. Nie wyłączaj weryfikacji TLS. Certyfikaty są ważne 30 dni; po demonstracji usuń dodane zaufanie, jeśli nie jest już potrzebne.

### 5. Zbuduj i uruchom usługi

Te polecenia są takie same w PowerShell i w terminalu macOS/Linux:

```sh
docker compose -f security-telemetry/compose.yml config --quiet
docker compose -f security-telemetry/compose.yml up --build -d
docker compose -f security-telemetry/compose.yml ps -a
```

Pierwsze uruchomienie pobiera obrazy i buduje usługi, więc może potrwać kilka minut. `volume-init` powinien zakończyć się statusem `Exited (0)` — to poprawne. Pozostałe usługi powinny działać. OAuth2-Proxy może przez chwilę uruchamiać się ponownie, zanim Keycloak będzie gotowy.

W razie problemów sprawdź:

```sh
docker compose -f security-telemetry/compose.yml logs --tail 50 keycloak api bff oauth gateway
```

Kod i stała konfiguracja usług są kopiowane do obrazów przy budowaniu, aby uniknąć błędów odczytu montowanych plików (`EIO`) w Docker Desktop na macOS. Sekrety i certyfikaty nadal są montowane tylko do odczytu, a dane pozostają w wolumenach. Po zmianie skryptów, konfiguracji lub kodu kolektora wykonaj ponownie `up --build -d`. Keycloak kopiuje definicję domeny z obrazu do katalogu importu w swoim wolumenie; import nadal nie nadpisuje istniejącej domeny.

### 6. Zaloguj się do aplikacji

Otwórz **https://id.localtest.me:8443/**. Domena powinna wskazywać `127.0.0.1`; jeżeli nie działa jej rozwiązywanie, dodaj lokalny wpis `127.0.0.1 id.localtest.me` w pliku `hosts` swojego systemu. Gdy pojawi się ekran bramy, wybierz logowanie przez dostawcę OIDC. Następnie zaloguj się w Keycloak.

Przy pierwszym imporcie powstają dwa konta:

| Konto | Rola w aplikacji | Plik z hasłem w katalogu sekretów |
|---|---|---|
| `test-user` | `user` — odczyt danych | `user_password` |
| `test-admin` | `user` i `admin` — odczyt i potwierdzanie alertów | `operator_password` |

Hasło odczytaj lokalnie, np. dla `test-user`:

**macOS/Linux:**

```sh
cat "$ZT_SECRETS_DIR/user_password"
```

**Windows — PowerShell:**

```powershell
Get-Content (Join-Path $env:ZT_SECRETS_DIR 'user_password')
```

Przy pierwszym logowaniu Keycloak poprosi o konfigurację TOTP: zeskanuj kod QR aplikacją uwierzytelniającą, wpisz aktualny kod i zapisz konfigurację. Przy kolejnych logowaniach używaj kodów z tej samej aplikacji. Nie umieszczaj haseł ani kodów QR w prezentacji lub raportach.

### 7. Sprawdź działanie

Po zalogowaniu pod adresem głównym **https://id.localtest.me:8443/** otworzy się polskojęzyczny **Panel Operacyjny Bezpieczeństwa (Web UI)** serwowany bezpośrednio przez pośrednika BFF (klienci automatyczni i testy dymne niepreferujące `Accept: text/html` nadal otrzymują na `GET /` status JSON). Panel nie przechowuje żadnych tokenów w `localStorage` ani `sessionStorage` — token CSRF pobrany z `/session` istnieje wyłącznie w pamięci RAM skryptu.

Zademonstruj oba konta (logując je kolejno po wylogowaniu albo w oddzielnych profilach przeglądarki):

1. **Scenariusz użytkownika podstawowego (`test-user`, rola `user`):**
   - Pasek stanu w nagłówku pokazuje aktywną sesję CSRF w RAM oraz rozpoznany na podstawie odpowiedzi API poziom **Widok standardowy (user)**.
   - W sekcji wspólnej widoczna jest **Telemetria segmentów** (`HOST-01`, `DB-01`) oraz karta alertu operacyjnego **`ALT-001`** (`status: otwarty`).
   - **Demonstracja odmowy dostępu Zero Trust (HTTP 403):** kliknij przycisk **„Potwierdź alert ALT-001”**. BFF zweryfikuje sesję i nagłówek `X-CSRF-Token`, po czym przekaże żądanie przez mTLS do FastAPI. FastAPI niezależnie zweryfikuje token JWT i odrzuci operację kodem **403 (`insufficient_scope`)** — panel wyświetli wyraźny baner odmowy dostępu.
   - W dolnej części ekranu zamiast danych administracyjnych wyświetla się kontrolowana karta **„Strefa administracyjna — dostęp ograniczony (HTTP 403, wymagana rola admin)”**.
   - Kliknij przycisk **„Wyloguj”** w nagłówku (wysyła `POST /logout` z `X-CSRF-Token` i przekierowuje przez `/oauth2/sign_out?...`). Jeżeli Keycloak wyświetli potwierdzenie wylogowania, zatwierdź je, aby zakończyć również sesję SSO.

2. **Scenariusz administratora aplikacji (`test-admin`, role `user` i `admin`):**
   - Po zalogowaniu nagłówek wskazuje **Widok administracyjny (admin)**.
   - Kliknij **„Potwierdź alert ALT-001”** — FastAPI autoryzuje żądanie kodem **200**, status alertu zmienia się na **`potwierdzony`**, a panel wyświetla komunikat powodzenia.
   - W **Strefie administracyjnej M4** dostępne są:
     - **Metryki detekcji i analityki ML (`/api/metrics`):** łączna liczba zdarzeń kolektora z rozbiciem na cztery źródła (`idp`, `proxy`, `application`, `api`), postęp workera ML (`updated_at`, `last_event_id`, `pending_events`, `scored_events`, `skipped_events`) oraz jakość modelu Gaussian Naive Bayes (macierz pomyłek 2×2, próg `0,65`, `accuracy`, `precision`, `recall`, `f1` i notatka o ograniczeniach danych syntetycznych).
     - **Centralne alerty bezpieczeństwa (`/api/security-alerts`):** tabela do 100 najnowszych alertów regułowych (`rule:`) i ML (`ml:`, wraz z `score`, cechami `failed_attempts_60s`, `distinct_users_60s`, `off_hours` oraz `model_version`) z filtrem źródła i oznaczeniem **Tylko do odczytu**.

W zakładce **Sieć (Network)** narzędzi deweloperskich przeglądarki możesz dodatkowo zweryfikować nagłówki `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, obecność `X-CSRF-Token` na żądaniach `POST` oraz fakt, że żadne tokeny OIDC/JWT nie trafiają do przeglądarki.

### 8. Zatrzymanie i ponowne uruchomienie

```sh
docker compose -f security-telemetry/compose.yml down
```

To zatrzymuje usługi i zachowuje konta, konfigurację oraz wolumeny. Do ponownego uruchomienia ustaw `ZT_SECRETS_DIR` na dotychczasowy katalog i wykonaj `up --build -d` z kroku 5. **Nie dodawaj `--volumes` do `down`**, jeżeli chcesz zachować użytkowników i dane Keycloak.

### Brak zmiennej `ZT_SECRETS_DIR`

Komunikat `The "ZT_SECRETS_DIR" variable is not set. Defaulting to a blank string.` oznacza, że bieżący terminal nie przekazuje ścieżki do sekretów. Compose odczytuje cały plik i rozwija ścieżki montowania także dla `stop`, `down`, `logs` i `ps`; konfiguracja zakończy się błędem `Set ZT_SECRETS_DIR`. Aktywacja `.venv` ani Condy nie ustawia tej zmiennej.

Przy kolejnych uruchomieniach, z głównego katalogu repozytorium, wykonaj:

```sh
# macOS/Linux — wpisz faktyczny katalog utworzony wcześniej przez setup_secrets.py
export ZT_SECRETS_DIR="$HOME/ZeroTrust-sekrety"
test -f "$ZT_SECRETS_DIR/admin_password" && test -f "$ZT_SECRETS_DIR/server-ca.crt"
docker compose -f security-telemetry/compose.yml config --quiet
docker compose -f security-telemetry/compose.yml up --build -d
docker compose -f security-telemetry/compose.yml ps
```

Jeżeli `test` lub walidacja konfiguracji kończy się błędem, popraw ścieżkę przed uruchomieniem usług. Samo `config --quiet` sprawdza konfigurację, nie obecność wszystkich plików sekretów. Jeśli użyto innego katalogu, zastąp przykładową ścieżkę jego pełnym adresem. Nie twórz nowych sekretów dla istniejących danych Keycloak. Gdy nie pamiętasz ścieżki, możesz odczytać ją bez wyświetlania sekretów z montowań istniejącego kontenera Keycloak w Docker Desktop, w zakładce **Inspect → Mounts** (źródło pliku `/run/secrets/admin_password`).

W PowerShell ustaw `$env:ZT_SECRETS_DIR = "$HOME/ZeroTrust-sekrety"`, a następnie wykonaj te same polecenia Compose. Po ustawieniu zmiennej można również powtórzyć wcześniejsze polecenie `stop`.

Aby uniknąć ponownego ustawiania w każdym terminalu, opcjonalnie utwórz ignorowany przez Git plik `security-telemetry/.env` zawierający **wyłącznie ścieżkę**, np.:

```dotenv
ZT_SECRETS_DIR=/Users/twoj-login/ZeroTrust-sekrety
```

Użyj pełnej ścieżki do istniejącego katalogu, bez `~`. Plik `.env` jest odczytywany przez Compose, ale **nie ustawia zmiennej w terminalu ani dla skryptów Pythona**. Przed testem `smoke_stack.py` wykonaj `export ZT_SECRETS_DIR="/pełna/ścieżka/do/istniejących/sekretów"` albo podaj tę ścieżkę bezpośrednio w `--secrets-directory`. Błąd `FileNotFoundError` przy `server-ca.crt` oznacza pustą lub błędną ścieżkę albo niekompletny katalog.

Compose odczyta ten plik przy poleceniach `docker compose -f security-telemetry/compose.yml ...` wykonywanych z katalogu repozytorium. Zmienna wyeksportowana w terminalu ma pierwszeństwo przed `.env`; jeśli wskazuje zły katalog, popraw ją albo wykonaj `unset ZT_SECRETS_DIR` (PowerShell: `Remove-Item Env:ZT_SECRETS_DIR`).

## Tworzenie użytkowników w Keycloak krok po kroku

Samodzielna rejestracja użytkowników jest wyłączona (`registrationAllowed=false`). Konta zakłada administrator. Panel `/admin/` jest celowo blokowany przez Nginx, dlatego w obecnej konfiguracji używamy oficjalnego narzędzia administracyjnego **`kcadm` wewnątrz kontenera Keycloak**. Nie trzeba odblokowywać panelu ani publikować dodatkowego portu.

Konto `bootstrap-admin` zarządza Keycloak. Konto `test-admin` oraz rola aplikacyjna `admin` **nie nadają uprawnień administratora Keycloak**.

### 1. Wejdź do kontenera

Po uruchomieniu aplikacji wykonaj w terminalu hosta:

```sh
docker compose -f security-telemetry/compose.yml exec keycloak /bin/bash
```

**Od tego miejsca polecenia wykonujesz w powłoce Linux wewnątrz kontenera**, również jeżeli hostem jest Windows. Nie zamieniaj ich na składnię PowerShell.

### 2. Uwierzytelnij administratora Keycloak

```bash
umask 077
KCADM_DIR="$(mktemp -d /tmp/zt-kcadm.XXXXXX)"
export KC_CLI_PASSWORD="$(cat /run/secrets/admin_password)"
/opt/keycloak/bin/kcadm.sh config credentials --config "$KCADM_DIR/config" --server http://localhost:8080 --realm master --user bootstrap-admin
unset KC_CLI_PASSWORD
```

Hasło jest pobierane z zamontowanego pliku bez wyświetlania. `http://localhost:8080` oznacza połączenie wewnątrz tego samego kontenera; komunikacja przeglądarki nadal korzysta z HTTPS. Sesja narzędzia administracyjnego trafia do tymczasowego katalogu, który usuniemy po zakończeniu.

Jeżeli hasło konta `bootstrap-admin` zostało później zmienione, użyj aktualnego hasła: pomiń polecenie `export KC_CLI_PASSWORD=...` i podaj je w odpowiedzi na pytanie narzędzia. Dane w pliku nie aktualizują się automatycznie po zmianie hasła w Keycloak.

### 3. Utwórz użytkownika w domenie `zero-trust`

Przykład tworzy konto `student`. Zmień nazwę i dane na właściwe dla konta demonstracyjnego:

```bash
/opt/keycloak/bin/kcadm.sh create users --config "$KCADM_DIR/config" -r zero-trust \
  -s username=student \
  -s enabled=true \
  -s firstName=Jan \
  -s lastName=Kowalski \
  -s email=student@example.invalid \
  -s emailVerified=true \
  -s 'requiredActions=["CONFIGURE_TOTP"]'
```

`-r zero-trust` jest ważne: użytkownicy aplikacji mają powstawać w tej domenie, a nie w administracyjnej domenie `master`. `CONFIGURE_TOTP` wymusi konfigurację drugiego składnika przy pierwszym logowaniu. `emailVerified=true` jest uproszczeniem dla lokalnych kont demonstracyjnych z adresem `.invalid`; rzeczywiste konta wymagają potwierdzania adresu e-mail i konfiguracji poczty.

Jeżeli konto o tej nazwie już istnieje, wybierz inną nazwę albo zarządzaj istniejącym kontem; nie usuwaj go automatycznie.

### 4. Ustaw hasło początkowe

```bash
read -r -s -p 'Podaj hasło początkowe nowego użytkownika: ' NEW_USER_PASSWORD
printf '\n'
/opt/keycloak/bin/kcadm.sh set-password --config "$KCADM_DIR/config" -r zero-trust --username student --new-password "$NEW_USER_PASSWORD" --temporary
unset NEW_USER_PASSWORD
```

Wpisywane hasło nie jest wyświetlane ani wpisywane dosłownie w historię powłoki. Parametr `--temporary` wymusza jego zmianę podczas pierwszego logowania. Przekaż hasło początkowe użytkownikowi poza repozytorium i raportem.

### 5. Przypisz rolę aplikacyjną

Dla zwykłego użytkownika:

```bash
/opt/keycloak/bin/kcadm.sh add-roles --config "$KCADM_DIR/config" -r zero-trust --uusername student --rolename user
```

Jeśli konto ma również wykonywać operacje administracyjne **w aplikacji**, przypisz dodatkowo rolę `admin`:

```bash
/opt/keycloak/bin/kcadm.sh add-roles --config "$KCADM_DIR/config" -r zero-trust --uusername student --rolename admin
```

Nie wykonuj drugiego polecenia dla kont, które mają mieć wyłącznie odczyt. Są to role domeny `zero-trust`, a nie uprawnienia zarządzania Keycloak.

### 6. Sprawdź role i zakończ administrację

```bash
/opt/keycloak/bin/kcadm.sh get-roles --config "$KCADM_DIR/config" -r zero-trust --uusername student
rm -- "$KCADM_DIR/config"
rmdir -- "$KCADM_DIR"
unset KC_CLI_PASSWORD NEW_USER_PASSWORD KCADM_DIR
exit
```

### 7. Sprawdź pierwsze logowanie nowego konta

Otwórz aplikację w osobnym profilu przeglądarki lub po wylogowaniu poprzedniego użytkownika. Zaloguj się jako `student`, zmień hasło początkowe i skonfiguruj TOTP zgodnie z ekranami Keycloak. Następnie sprawdź odczyt danych oraz operację potwierdzania alertu z kroku 7 instrukcji uruchomienia. Po późniejszej zmianie ról wyloguj i zaloguj użytkownika ponownie, aby otrzymał nowy token z aktualnymi rolami.

Użytkownicy są przechowywani w wolumenie Keycloak. Dodawanie ich do `identity/realm.json` po pierwszym uruchomieniu nie aktualizuje istniejącej domeny; powyższa procedura administracyjna działa na rzeczywistych danych uruchomionego systemu.

Opis poleceń administracyjnych i zarządzania kontami: [oficjalna dokumentacja Keycloak](https://www.keycloak.org/docs/latest/server_admin/#admin-cli).

## Podział odpowiedzialności

| Osoba i rola | Odpowiedzialność | Dowód ukończenia |
|---|---|---|
| Ronnie — programista i architekt | Architektura, wspólne kontrakty API/tokenów/logów, autoryzacja w FastAPI, prywatne API i mTLS wspólnie z Sebastianem | Poprawna akceptacja i odrzucanie tokenów Keycloak, prywatne połączenie z API i powtarzalne testy API |
| Sebastian — bezpieczeństwo i telemetria | Keycloak, MFA, brama dostępu, certyfikaty, normalizacja logów i analiza anomalii | Rzeczywiste logowanie, cztery źródła w centralnych logach i alert widoczny dla operatora |
| Fabian — testowanie | Testy obu ról, błędnych tokenów i prób obejścia zabezpieczeń oraz zebranie dowodów | Powtarzalne scenariusze obejmujące cały przepływ i raporty bez danych wrażliwych |
| Adam — interfejs użytkownika | Panel korzystający z dostarczonego BFF, integracja sesji, CSRF i wylogowania, obsługa 401/403 | Widoki użytkownika i administratora oraz czytelna odmowa dostępu |
| Adrian — integracja i CI | Wspólne środowisko Compose, potok automatyzacji, instrukcja uruchomienia i raport końcowy | Powtarzalne uruchomienie oraz zintegrowane sprawdzenia |

## Przyjęte decyzje integracyjne

Domena tożsamości Keycloak: `zero-trust`; role: `user` i `admin`; odbiorca tokena (`audience`): `zero-trust-api`; tokeny dostępu podpisane algorytmem RS256 z tablicą `roles`. Obie role mogą odczytywać telemetrię i alerty, a `admin` może dodatkowo potwierdzać alerty. Ścieżki API: `/api/telemetry`, `/api/alerts`, `/api/alerts/{id}/ack`.

OAuth2-Proxy odpowiada za logowanie i sesję przeglądarki. Dane sesji i tokeny pozostają po stronie serwera w Redis; przeglądarka otrzymuje jedynie identyfikator sesji. BFF przekazuje token dostępu do API przez mTLS. FastAPI niezależnie weryfikuje token. Na hoście udostępniona jest tylko brama dostępu, na adresie pętli zwrotnej. Logi zawierają czas UTC i identyfikatory korelacji, bez danych uwierzytelniających ani pełnych tokenów.
