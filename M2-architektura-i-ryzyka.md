# M2 — architektura Zero Trust i ryzyka lokalnego prototypu

Stan decyzji: 12 grudnia 2026 r. **Panel bezpieczeństwa, Keycloak, FastAPI i najpierw lokalne uruchomienie w Dockerze.** Dokument opisuje zaimplementowaną konfigurację i pozostałe czynności odbiorowe; nie stanowi potwierdzenia pełnego odbioru systemu w środowisku zespołu.

## Komponenty i granice zaufania

```mermaid
flowchart LR
    Browser[Przeglądarka] -->|HTTPS :8443| Gateway[Nginx — brama dostępu]
    Gateway --> OAuth[OAuth2-Proxy — kontrola sesji]
    OAuth <-->|OIDC Code + PKCE| Keycloak[Keycloak — tożsamość]
    OAuth --> Redis[Redis — magazyn sesji]
    OAuth --> BFF[Interfejs / pośrednik BFF]
    BFF -->|HTTPS + mTLS + token użytkownika| API[FastAPI]
    API -->|HTTPS JWKS i weryfikacja certyfikatu| Keycloak
    Keycloak -. JSONL .-> Collector[Kolektor SQLite / alerty regułowe]
    Gateway -. JSONL .-> Collector
    BFF -. JSONL .-> Collector
    API -. JSONL .-> Collector
    Collector -->|Odczyt bazy zdarzeń| ML[Python — Gaussian Naive Bayes]
    ML --> DBML[SQLite — alerty ML i postęp]
    API -->|Odczyt centralnych alertów| Collector
    API -->|Odczyt alertów ML i metryk| DBML
```

| Granica / sieć | Uczestnicy | Przeznaczenie |
|---|---|---|
| `edge` | Nginx, OAuth2-Proxy, Keycloak | Ruch z przeglądarki i przekazywanie żądań OIDC |
| `application` | OAuth2-Proxy, BFF | Dostęp do aplikacji po uwierzytelnieniu |
| `api` | BFF, FastAPI | Prywatne żądania aplikacyjne chronione przez mTLS |
| `identity` | FastAPI, Keycloak, jednorazowa usługa inicjalizująca wolumeny | Dostęp API do publicznych kluczy podpisujących |
| `sessions` | OAuth2-Proxy, Redis | Sesje po stronie serwera, chronione hasłem; brak portu udostępnionego na hoście |
| `telemetry` | Kolektor, usługa analityki ML | Bez portu hosta; wymiana danych przez lokalne wolumeny. Logi źródłowe oraz baza kolektora dla ML są tylko do odczytu |

Wszystkie prywatne sieci Dockera są wewnętrzne. Sieć mostkowa `edge`, połączona z hostem, umożliwia publikowanie portu i ruch wychodzący. Tylko Nginx udostępnia port na hoście, pod adresem `127.0.0.1:8443`. FastAPI nie współdzieli sieci z Nginx ani OAuth2-Proxy. Kolektor odczytuje wolumeny z logami, zamiast uzyskiwać dostęp do sieci aplikacji. Izolacja kontenerów wyznacza granice lokalnej demonstracji; rzeczywiste połączenie chmury z siecią lokalną pozostaje kolejnym etapem.

Zakończenie połączeń TLS: Nginx obsługuje połączenie HTTPS z przeglądarką; Keycloak udostępnia również wewnętrzny HTTPS dla JWKS. Uvicorn, czyli serwer uruchamiający aplikację FastAPI, obsługuje TLS API i wymaga certyfikatu klienta wystawionego przez oddzielny urząd certyfikacji (CA) dla BFF. Połączenia Nginx/OAuth2-Proxy/BFF korzystają z HTTP w odizolowanych sieciach lokalnych. Administratorzy hosta i Dockera pozostają zaufani. Sama sieć kontenerowa nie uwierzytelnia usług i nie chroni przed przejęciem innej usługi znajdującej się w tej samej sieci.

## Uwierzytelnianie, autoryzacja i kontrakt sesji

- Domena tożsamości (`realm`): `zero-trust`; kanoniczny adres wystawcy tokenów (`issuer`): `https://id.localtest.me:8443/realms/zero-trust`.
- Poufny klient OAuth, czyli klient mogący przechowywać sekret po stronie serwera: `zero-trust-gateway`. Przepływ Authorization Code z PKCE S256. Logowanie aplikacji przez bezpośrednią wymianę hasła na token oraz samodzielna rejestracja użytkowników są wyłączone. Oba konta testowe wymagają konfiguracji TOTP, czyli czasowego kodu z aplikacji uwierzytelniającej.
- Token dostępu: podpis RS256, pole `aud` zawierające `zero-trust-api`, niepuste `sub`, wymagane `exp` i tablica `roles`. Ważność: 300 sekund. Rola `user` pozwala na odczyt; `admin` na odczyt i potwierdzanie alertów.
- FastAPI niezależnie sprawdza podpis, dozwolony algorytm, wystawcę, odbiorcę, identyfikator użytkownika i termin ważności; sprawdza również `nbf` i `iat`, jeśli występują. Nie stosuje dodatkowej tolerancji czasowej. Role odczytuje wyłącznie ze zweryfikowanego tokena. Poprawnie uwierzytelniony użytkownik bez rozpoznanej roli otrzymuje 403.
- Adres JWKS, czyli zbioru publicznych kluczy podpisujących, jest konfigurowany przez operatora: `https://keycloak:8443/realms/zero-trust/protocol/openid-connect/certs`. Celowo różni się od kanonicznego adresu wystawcy; TLS sprawdza nazwę `keycloak` w polu SAN certyfikatu. Token nie może nadpisać żadnego z tych adresów. Ważność pamięci podręcznej kluczy wynosi 300 sekund, limit oczekiwania na odpowiedź — 3 sekundy, a minimalny odstęp między wymuszonymi odświeżeniami dla nieznanego klucza — 30 sekund. Liczba prób nie jest nieograniczona. Nowy klucz po rotacji może zostać odrzucony podczas tego odstępu. Błąd weryfikacji skutkuje odmową dostępu z kodem 401. Podczas awarii dostawcy tożsamości (IdP) klucze z pamięci podręcznej mogą działać do czasu jej wygaśnięcia.
- OAuth2-Proxy zarządza sesją i przekazuje token dostępu do prywatnego BFF w nagłówku `X-Forwarded-Access-Token`. Nginx usuwa nagłówki tożsamości i tokenów dostarczone przez klienta oraz nadpisuje nagłówki korelacji i adresu IP. BFF przekazuje do FastAPI nagłówek `Authorization: Bearer ...`. Tokeny są przechowywane w zaszyfrowanych sesjach Redis; przeglądarka otrzymuje jedynie identyfikator sesji. Redis jest chroniony hasłem i odizolowany w sieci sesji. Trwały zapis jest wyłączony, więc restart Redis kończy aktywne sesje bramy. Tokeny uwierzytelniające nie są zwracane przeglądarce ani zapisywane w jej pamięci przez aplikację.
- Ciasteczko sesyjne przeglądarki: `__Host-zt`, atrybuty Secure, HttpOnly i SameSite=Lax, ważność pięć minut. Endpoint `/session` udostępnia powiązany z sesją token ochrony CSRF, wyliczony przez HMAC, oraz odpowiadające mu ciasteczko HttpOnly. Dla żądań POST BFF wymaga zgodnego nagłówka Origin, tokena CSRF w nagłówku i ciasteczka. Dostęp z innych źródeł nie jest włączony.
- Wylogowanie: POST `/logout` przechodzi kontrolę CSRF, usuwa ciasteczko CSRF i zwraca ustalony `redirect_url`. Interfejs przechodzi pod ten adres, aby wylogować użytkownika z OAuth2-Proxy, a następnie z Keycloak. Keycloak może wymagać potwierdzenia, ponieważ token tożsamości nie jest przekazywany do przeglądarki. Potwierdzenie kończy sesję jednokrotnego logowania (SSO). Wydane wcześniej JWT mogą pozostać ważne do `exp`; natychmiastowe globalne unieważnianie nie jest zaimplementowane.

Publiczne ścieżki Keycloak są udostępniane przez Nginx. Ścieżki administracyjne `/admin/` pozostają zablokowane; administracja wymaga dostępu operatora wewnątrz Dockera. Początkowy import domeny tożsamości dotyczy wyłącznie nowego wolumenu danych Keycloak. Istniejące domeny wymagają świadomej migracji administracyjnej, bez usuwania wolumenów w celu ponowienia importu.

## API i przepływ danych

| Endpoint | Wymagana rola | Wynik poprawnego żądania |
|---|---|---|
| `GET /healthz` | JWT niewymagany, ale mTLS API nadal obowiązuje | Podstawowa informacja o działaniu procesu |
| `GET /api/telemetry` | `user` lub `admin` | Lista syntetycznych danych telemetrycznych |
| `GET /api/alerts` | `user` lub `admin` | Syntetyczny alert `ALT-001` |
| `POST /api/alerts/{alert_id}/ack` | `admin` | `{"id":"ALT-001","status":"potwierdzony"}` |
| `GET /api/security-alerts` | `admin` | Do 100 najnowszych centralnych alertów regułowych i ML, tylko do odczytu |
| `GET /api/metrics` | `admin` | Metryki walidacji i stan przetwarzania zdarzeń |

Zachowano istniejący format odpowiedzi list i polskie wartości pól. Role niezależnej demonstracji `audytor`/`operator` zastąpiono w zintegrowanym wariancie rolami `user`/`admin`. Początkowy stan alertu to `otwarty`; wielokrotne potwierdzenie daje ten sam wynik, a restart API przywraca stan początkowy. Jeden proces roboczy przechowuje stan demonstracji w pamięci. Syntetyczny alert panelu jest oddzielony od centralnych alertów regułowych i ML. Nowe widoki centralnych alertów i metryk wymagają roli aplikacyjnej `admin`; administrator Dockera ma również dostęp operatorski do baz.

Brak lub błędne uwierzytelnienie: 401 z nagłówkiem `WWW-Authenticate: Bearer`; niewystarczające uprawnienia: 403; nieznany zasób: 404. Błędy mają format `{"error":"..."}`. Zintegrowane API nie udostępnia lokalnego logowania ani wylogowania i nie nadaje uprawnień na podstawie nagłówków tożsamości. Pierwotny `local_api.py` i jego skrypty pozostają oddzielną demonstracją.

1. Przeglądarka otwiera bramę przez HTTPS; przy braku sesji OAuth2-Proxy przekierowuje użytkownika do Keycloak.
2. Keycloak uwierzytelnia użytkownika hasłem i kodem TOTP; przepływ Code z PKCE ustanawia sesję bramy.
3. OAuth2-Proxy przekazuje uwierzytelnione żądanie i token dostępu do BFF, czyli serwerowego pośrednika dla interfejsu.
4. Interfejs odczytuje `/session` i dołącza otrzymany token CSRF w nagłówku `X-CSRF-Token` do operacji POST.
5. BFF przekazuje przez mTLS wyłącznie jawnie zdefiniowane żądania do zasobów, token dostępu, zaufany adres IP klienta i identyfikator korelacji. Zwraca JSON z API, bez przekazywania jego ciasteczek ani tokenów do przeglądarki.
6. FastAPI niezależnie uwierzytelnia użytkownika i sprawdza uprawnienia, zapisuje wynik w logach i zwraca odpowiedź przez BFF.

## Sekrety i telemetria

`setup_secrets.py` tworzy nowy katalog poza repozytorium i odmawia nadpisania istniejącego. Uprawnienia katalogu w systemach POSIX to 0700; w Windows lista kontroli dostępu (ACL) ogranicza dostęp do bieżącego użytkownika i SYSTEM. Poszczególne pliki są czytelne dla użytkowników procesów kontenerowych; chroniony katalog nadrzędny ogranicza dostęp na hoście. Każdy klucz jest montowany tylko w usłudze, która go potrzebuje. Klucze prywatne urzędów certyfikacji serwera i klienta pozostają na hoście. Certyfikaty demonstracyjne wygasają po 30 dniach; odnowienie jest ręczne. Weryfikacja TLS musi pozostać włączona.

Nginx generuje `request_id`; BFF i API przekazują go dalej, a dla brakujących lub niepoprawnych wartości generują losowy identyfikator zastępczy. Identyfikator nie stanowi dowodu tożsamości. Schemat logu audytowego API: `timestamp`, `service`, `event_type`, skrót identyfikatora `user_id`, `role`, `source_ip`, `peer_ip`, wzorzec ścieżki `endpoint`, `status_code`, `method`, `request_id`. Pole `source_ip` przekazuje BFF posiadający certyfikat; `peer_ip` wskazuje rzeczywistego partnera połączenia. Nie są zapisywane parametry zapytania URL, surowe ścieżki z wartościami użytkownika, dane uwierzytelniające, treści żądań ani tokeny. Znormalizowany schemat kolektora obecnie pomija `peer_ip`; źródłowe logi API zachowują to pole. Identyfikatory użytkowników API są pseudonimizowane skrótem SHA-256; identyfikatory Keycloak nie są jeszcze normalizowane identycznie, co ogranicza korelację użytkownika między źródłami. Identyfikatory żądań łączą logi proxy, BFF i API; IdP nie musi ich dostarczać.

Kolektor cyklicznie odczytuje wolumeny JSONL wszystkich czterech komponentów, zamontowane tylko do odczytu, i stosuje reguły wykrywania anomalii. Pozycje odczytu plików są zatwierdzane transakcyjnie razem z przyjętymi zdarzeniami. Restart nie powiela już przeczytanych linii. Niepełne linie czekają na uzupełnienie; zmiana pliku i wykrywalne skrócenie resetują jego pozycję. Nadal brakuje deduplikacji ponownie wysłanych zdarzeń producenta, retencji i odpornej kolejki. Pierwsze przejście ze starej bazy bez pozycji wymaga jawnego ustalenia końców plików — procedura i ryzyko pominięcia nieprzyjętych linii są opisane w README. Baza i alerty nie są automatycznie usuwane.

## Analityka ML i centralne widoki bezpieczeństwa

Wyniki lokalnego sprawdzenia integracji: [walidacja M4](VALIDATION-M4.md).

Z paczki `ZeroTrustLocalAPI` przeniesiono Gaussian Naive Bayes, dane i pomysł odczytu centralnych alertów oraz metryk. Własne IdP, brama i kolektor z paczki nie są uruchamiane. Dotychczasowe uwierzytelnianie, mTLS i role pozostają obowiązujące.

Usługa `analytics` w Pythonie odczytuje SQLite kolektora z wolumenu zamontowanego tylko do odczytu. Analizuje wyłącznie `login_error`/`login_failed` z `service=idp`; zdarzenia innych usług przesuwają postęp odczytu, ale nie są punktowane. Dla każdego błędu liczy okno 60 sekund z jednego IP według czasu zdarzenia i wyłącznie spośród zdarzeń już przyjętych. Przyszłe zdarzenia nie zwiększają liczników starszego wpisu.

Cechy modelu to liczba błędów, liczba różnych rozpoznanych użytkowników oraz flaga czasu poza 06:00–22:00 UTC. Brak identyfikatora nie jest zastępowany użytkownikiem `null`; jeśli log IdP zawiera nazwę celu logowania, kolektor zapisuje jej pseudonim SHA-256. Liczba brakujących identyfikatorów jest zachowana w szczegółach alertu. Udane logowanie nie kasuje wcześniejszych błędów z okna. Brak adresu IP lub nieprawidłowy czas powoduje pominięcie punktowania i zwiększa licznik pominięć. Kolektor zachowuje flagę `timestamp_valid`, aby nadanie czasu przyjęcia nie ukrywało błędnego czasu źródłowego. Przy migracji historyczne wpisy otrzymują domyślną flagę poprawności, ponieważ nie ma ich oryginalnej informacji o walidacji czasu; ten fragment historii wymaga przeglądu.

Model jest trenowany przy starcie na wersjonowanym CSV, bez uczenia na napływających logach. Próg **0,65** jest wspólny dla detekcji i walidacji. Wynik `score` to ocena podejrzaności, bez gwarancji kalibracji prawdopodobieństwa ataku. ML nie blokuje użytkownika. Kolejne alerty dla jednego IP w przedziale 60 sekund są tłumione, również dla wpisów przyjętych poza kolejnością.

Oddzielny wolumen `analytics_data` zawiera bazę alertów ML, wersję modelu, wyniki walidacji i ostatni przetworzony identyfikator zdarzenia. Postęp i alerty są zatwierdzane w jednej transakcji. Restart ponawia wyłącznie niezatwierdzoną partię. Zmiana identyfikatora źródłowej bazy, danych lub progu wymaga świadomej migracji analityki; nie miesza się wyników różnych wersji.

FastAPI ma dostęp tylko do odczytu obu baz. Odczyt ograniczony do administratora zwraca alerty z prefiksami `rule:` i `ml:`; nie zmienia kontraktu `/api/alerts` ani potwierdzania `ALT-001`. Metryki zawierają macierz pomyłek, precision, recall, F1, accuracy, próg, wersję modelu, liczebność zbiorów, czas aktualizacji i zaległość odczytu. Brak baz, niezgodne źródło lub brak aktualizacji analityki przez ponad 15 sekund oznacza kontrolowane 503. BFF przekazuje jedynie jawnie zdefiniowane nowe ścieżki; decyzję o uprawnieniach nadal podejmuje FastAPI.

Przyjęte rozwiązanie wykorzystuje lokalne SQLite/WAL. Aktywni zapisujący utrzymują pliki WAL/SHM, a czytelnicy otwierają bazy w trybie `mode=ro`, bez `immutable=1`. Nie należy przenosić tej wymiany na NFS ani oddzielne hosty; wdrożenie rozproszone będzie wymagało osobnego interfejsu usługowego.

### Dane i wiarygodność pomiaru

W dostarczonej paczce 11 z 12 przykładów walidacyjnych pokrywało się z treningiem. Oryginalny plik zachowano wyłącznie jako materiał porównawczy. Bieżące zbiory zawierają 20 przykładów treningowych i 12 nowych walidacyjnych, bez wspólnych wektorów cech; rozłączność jest sprawdzana przy starcie. Etykiety nadal są ręcznie przygotowanymi scenariuszami, nie dowodami rzeczywistych ataków. Rozłączność nie oznacza reprezentatywności ani niezależności statystycznej.

Metryki oblicza się ponownie poleceniem `python -m zero_trust.analytics`; nie przejmuje się wyników z dokumentacji starego demonstratora. Pochodzenie, wersjonowanie i ograniczenia opisuje [katalog danych ML](datasets/login-anomalies/v1/README.md). Przed oceną praktycznej skuteczności potrzebne są niezależnie oznaczone dane zespołu, rozdzielenie w czasie i pomiar fałszywych alarmów w normalnym ruchu.

### Ryzyka i ograniczenia analityki

| Ryzyko | Ograniczenie i pozostałe zadanie |
|---|---|
| Fałszywe lub przeoczone alarmy | ML jest sygnałem do przeglądu, bez automatycznej blokady; potrzebna ocena na reprezentatywnych danych |
| Zatrucie danych treningowych | Brak automatycznego uczenia na logach; wersjonowane dane i przegląd zmian w repozytorium |
| Powielenie zdarzeń po awarii | Transakcyjne pozycje plików i postęp ML; ponowne wysłanie treści przez producenta nadal wymaga osobnej deduplikacji |
| Błędne zegary i brak tożsamości | Czas UTC, flaga jakości czasu i licznik brakujących identyfikatorów; synchronizacja zegarów pozostaje wymaganiem środowiska |
| Ujawnienie zdarzeń bezpieczeństwa | Tylko `admin` odczytuje centralne widoki; bazy API są tylko do odczytu, bez nowych publicznych portów |
| Awaria lub zaległość analityki | Kontrolowane 503 po braku aktualizacji, jawna zaległość w metrykach; operator nadal musi monitorować usługi |

## Odpowiedzialność i odbiór

| Osoba | Zakres dostarczenia |
|---|---|
| Ronnie | Architektura i kontrakty, FastAPI/JWT/role, kontener API i audyt, integracja mTLS oraz przekazanie testów API |
| Sebastian | Keycloak, brama i MFA, certyfikaty wspólnie z Ronniem, kolektor i alerty regułowe, odbiór rzeczywistego logowania i sesji |
| Adam | Interfejs panelu korzystający z dostarczonego BFF, obsługa ładowania i odpowiedzi 401/403 oraz wylogowania |
| Fabian | Powtarzalne testy całego przepływu i scenariuszy odmowy, zebranie dowodów oraz niezależna ocena telemetrii |
| Adrian | Zintegrowane uruchomienie Compose, ciągła integracja i potok automatyzacji oraz demonstracja i raport końcowy |

Testy automatyczne obejmują rzeczywiste podpisy RSA, pobieranie JWKS przez HTTPS, pamięć podręczną, rotację kluczy, ograniczenie odświeżeń i awarię dostępu do kluczy, błędne pola tokena, macierz uprawnień ról, bezpieczne zdarzenia audytowe, ochronę CSRF w BFF, przekazywanie tokenów i adres wylogowania, odrzucenie rzeczywistego połączenia TLS bez prawidłowego certyfikatu klienta, zabezpieczenia generowania certyfikatów i statyczną kontrolę granic sieci Compose. Zachowano pierwotne testy mechanizmów niezależnej demonstracji API.

Tymczasowe lokalne środowisko Docker przeszło podstawowe sprawdzenia integracyjne — zobacz [wyniki walidacji](VALIDATION.md). Poniższą listę należy powtórzyć podczas odbioru we wspólnym środowisku zespołu:

- [ ] Wszystkie usługi uruchamiają się; metadane OIDC Keycloak i pola tokenów są zgodne z kontraktem.
- [ ] Oba konta konfigurują TOTP i logują się; potwierdzono sesję przeglądarki, wygasanie i wylogowanie z Keycloak.
- [ ] Odczyty użytkownika działają; jego próba potwierdzenia alertu zwraca 403; potwierdzenie przez administratora działa.
- [ ] Zmodyfikowane i wygasłe tokeny oraz tokeny z nieprawidłowym odbiorcą powodują 401 w rzeczywistym API.
- [ ] Brak lub niezaufany certyfikat klienta powoduje odrzucenie TLS; poprawny certyfikat BFF umożliwia połączenie.
- [ ] API nie jest dostępne przez opublikowany port hosta ani bezpośrednio z sieci bramy.
- [ ] Cztery rzeczywiste źródła docierają do kolektora; potwierdzono korelację i brak sekretów w logach.
- [ ] Syntetyczna seria błędów powoduje alert widoczny dla operatora; zebrano dowody bez danych wrażliwych.

Interfejs panelu, odbiór w środowisku zespołu, rzeczywiste wdrożenie hybrydowe, trwały stan aplikacji, produkcyjne zarządzanie tożsamością, danymi i infrastrukturą klucza publicznego (PKI) oraz walidacja ML na reprezentatywnych danych pozostają poza zakresem potwierdzonego ukończenia.

Dodatkowe kryteria odbioru M4:

- [ ] Rzeczywista seria błędnych logowań Keycloak generuje alert regułowy i ML.
- [ ] `admin` odczytuje `/api/security-alerts` i `/api/metrics`, a `user` otrzymuje 403.
- [ ] Restart kolektora i analityki nie powiela przetworzonych zdarzeń ani alertów.
- [ ] Niedostępna lub zatrzymana analityka daje 503, bez ujawniania szczegółów bazy.
- [ ] Raport metryk podaje próg, wersję danych, liczebność i ograniczenia zbioru syntetycznego.
