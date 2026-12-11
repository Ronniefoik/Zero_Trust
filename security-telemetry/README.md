# Security i telemetria — instrukcja zespołu

Zakres Sebastiana, ułożony według etapów: [M1](etapy/M1-wymagania.md), [M2](etapy/M2-projekt.md), [M3](etapy/M3-wdrozenie.md), [M4](etapy/M4-telemetria.md). To lokalny zestaw integracyjny; status wykonania jest podany przy każdym etapie. Projekt nie przesądza, czym zajmuje się przyszła aplikacja.

## Pliki i przepływ

`identity/` — Keycloak; `gateway/` — Nginx i OAuth2-Proxy; `telemetry/` — kolektor SQLite, detektor regułowy, most JSONL, testy i ocena na danych syntetycznych. `compose.yml` łączy komponenty, `setup.ps1` tworzy lokalne sekrety, a `etapy/` opisuje założenia i dowody.

```text
przeglądarka --TLS--> Nginx --> OAuth2-Proxy --> zastępcza strona / przyszły BFF
                        |             |
                        +-- Keycloak -+
Keycloak i Nginx --pliki--> kolektor SQLite --> alerty dostępne operatorowi
aplikacja i API --JSONL/HTTP + sekret--> kolektor
BFF --mTLS/tunel po uzgodnieniu--> API Ronniego (niepołączone w tym demo)
```

Kontenery nie zostały uruchomione i nie stanowią dowodu odbioru. Na komputerze opracowania nie wykryto Docker Desktop ani WSL. Jest to konfiguracja demonstracyjna, związana z loopback, nie instalacja produkcyjna. Sekrety i konta powstaną po uruchomieniu, a konfiguracja MFA musi zostać sprawdzona z aplikacją TOTP.

## Start Windows

Potrzebne: Docker Desktop z Compose, dostęp do rejestrów obrazów, PowerShell oraz aplikacja TOTP. W katalogu `security-telemetry`:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
$env:ZT_SECRETS_DIR = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'ZeroTrust-sekrety').Replace('\','/')
docker compose config
docker compose up --build -d
docker compose ps
```

Skrypt tworzy hasła, sekrety i lokalny certyfikat w `Dokumenty\ZeroTrust-sekrety`, poza projektem; ogranicza ACL do bieżącego konta i SYSTEM. Odmawia nadpisania istniejącego katalogu. Ścieżkę `ZT_SECRETS_DIR` trzeba ustawić ponownie w każdej sesji PowerShell. Jeśli skrypt przerwie się przy pierwszym wykonaniu, przed ponowieniem sprawdź, czy folder zawiera potrzebne dane — nie usuwa on sam istniejących sekretów.

Otwórz `https://id.localtest.me:8443/`. DNS `localtest.me` powinien wskazywać 127.0.0.1; w razie potrzeby można ustawić lokalny wpis hosts. Certyfikat `tls.crt` jest samopodpisany: przed testem należy jawnie mu zaufać na maszynie demonstracyjnej albo użyć certyfikatu zaufanej lokalnej CA. Po zakończeniu usuń zaufanie do certyfikatu testowego. Nie wyłączaj walidacji TLS w kodzie aplikacji. Jeśli OAuth2-Proxy wystartuje przed Keycloak, kontener jest ponawiany. Diagnostyka: `docker compose logs` i `docker compose ps`; surowe logi traktuj jako wrażliwe.

Konta `test-user` i `test-admin` mają hasła odpowiednio w plikach `user_password` i `operator_password` w folderze sekretów. Odczyt lokalny: `Get-Content (Join-Path $env:ZT_SECRETS_DIR 'user_password')`. Przy pierwszym logowaniu realm wymaga ustawienia TOTP; należy zachować dostęp do aplikacji uwierzytelniającej. Konto `bootstrap-admin` służy wyłącznie do administracji Keycloak; trasa `/admin/` jest zablokowana od strony przeglądarki.

`docker compose down` zatrzymuje kontenery i pozostawia wolumeny. Import realm zachodzi przy pierwszym utworzeniu — późniejsza zmiana pliku importu lub haseł nie aktualizuje istniejących kont i klientów. Administrator musi wprowadzić zmiany w Keycloak. Nie usuwaj istniejących wolumenów w celu ponowienia importu bez decyzji zespołu.

## Integracja BFF i API

Kontrakt do zatwierdzenia przez Ronniego, Adama i Sebastiana: issuer `https://id.localtest.me:8443/realms/zero-trust`, `aud=zero-trust-api`, `roles` jako tablica `user` i/lub `admin`, `sub` jako identyfikator. API niezależnie weryfikuje podpis z JWKS, algorytm, `iss`, `aud`, `exp`, `nbf` i role. Rzeczywiste wartości i claimy trzeba sprawdzić po pierwszym uruchomieniu, bez wypisywania tokenów do logu.

Obecne `local_api.py` używa własnych tokenów HS256 i ról `audytor`/`operator`. Tryb `trusted_gateway` ufa nagłówkom za mTLS; nie spełnia założenia niezależnej weryfikacji JWT Keycloak. Nie jest obecnie podłączony do bramy. Zaproponowany zakres: Ronnie dostosowuje walidację, mapowanie ról i endpointy, a wspólnie z Sebastianem ustala połączenie mTLS lub tunel, certyfikaty i firewall. Plik `gateway/api-mtls.conf.example` przedstawia schemat pośrednika mTLS; nie jest uruchomiony ani nie tworzy połączenia. Wymaga skonfigurowania klientów, CA, DNS i API.

Adam/Adrian: dodajcie usługę BFF do Compose i podmieńcie `--upstream` w `gateway/oauth-start.sh`; nie publikujcie jej bezpośrednio. Brama przekazuje token w `X-Forwarded-Access-Token` wyłącznie zaufanej usłudze; Nginx usuwa nagłówek o tej nazwie dostarczony przez użytkownika. BFF nie zwraca tokena przeglądarce ani go nie loguje. Nginx generuje `X-Request-ID` i nadpisuje nagłówek przychodzący, BFF przekazuje go do API. Uzgodnić ochronę CSRF, odpowiedzi 401/403 i proces rotacji certyfikatów.

`/oauth2/sign_out` kończy tylko lokalną sesję bramy, nie automatycznie sesję Keycloak. Istniejące ciasteczko może działać do końca ważności; podpisany token weryfikowany offline może działać do `exp` mimo zamknięcia sesji IdP. Natychmiastowe globalne unieważnienie wymaga dodatkowego stanu po stronie serwera lub introspekcji i jest otwartym zadaniem.

## Logi i uruchomienie analizy

Kolektor czyta pliki Nginx i zdarzenia Keycloak, a od aplikacji/API przyjmuje `POST /events` z sekretem `ingest_secret`: z hosta wyłącznie `http://127.0.0.1:19090/events`, w sieci Compose `http://telemetry:8080/events`. Jest to demonstracyjny HTTP w sieci lokalnej; w środowisku rozproszonym wymagane są TLS/mTLS, oddzielne tożsamości producentów i ograniczenia dostępu.

Obecny plik audytowy Ronniego można przekazywać na tym samym komputerze, uruchamiając w osobnym terminalu:

```powershell
# Po ustawieniu $env:ZT_SECRETS_DIR i uruchomieniu Compose:
node .\telemetry\ship-jsonl.js ..\logs\audit.jsonl (Join-Path $env:ZT_SECRETS_DIR 'ingest_secret') api
```

Most czyta plik od początku, następnie obserwuje dopisywanie; nie ma trwałego checkpointu i po restarcie może powielić wpisy. Kod obecnego API musi wcześniej utworzyć plik `logs/audit.jsonl`. Logi nowej aplikacji można podłączać analogicznie, przekazując `application`, albo bezpośrednio przez HTTP z właściwym sekretem. To gotowe interfejsy integracyjne, lecz realna aplikacja nie istnieje i pełnego przesyłu jeszcze nie potwierdzono.

Pola: `timestamp` UTC ISO 8601, `service` (`idp`, `proxy`, `application`, `api`), `event_type`, `user_id` (pseudonim lub `null`), `role`, `source_ip`, `endpoint`, `status_code`, `method`, `request_id`, opcjonalnie `user_agent`. Kolektor zapisuje tylko te pola, usuwa query, hashuje User-Agent i ogranicza wielkość danych wejściowych. Dla obecnego API mapuje `event` na `event_type`, a `actor`/`principal` na `user_id`. Przykład:

```json
{"timestamp":"2026-12-09T10:00:00Z","service":"api","event_type":"request","user_id":"pseudonim-sub","role":"user","source_ip":"192.0.2.10","endpoint":"/api/data","status_code":200,"method":"GET","request_id":"a24b7cd9","user_agent":"przykladowy-klient"}
```

Nie przekazuj haseł, cookies, tokenów ani danych z treści żądań w żadnym polu, także w ścieżkach URL. Lista pól i hash User-Agent nie gwarantują usunięcia sekretu błędnie wstawionego w dozwolone pole. Surowe logi IdP mogą zawierać metadane osobowe — wymagają ograniczenia dostępu i kontroli przed odbiorem. Brak automatycznej retencji/rotacji i odpornej kolejki; kolektor może ponownie czytać pliki po restarcie. Rzeczywiste wdrożenie wymaga tych elementów oraz synchronizacji czasu hostów.

Przykładowy alert i widok dla operatora z dostępem do Dockera:

```powershell
docker compose exec -T telemetry node demo.js
docker compose exec -T telemetry node alerts.js
```

Testy i ocena na sztucznym, oznaczonym zbiorze (Node.js 24+):

```powershell
node --test telemetry/collector.test.js
node telemetry/evaluate.js
```

Opis metryk, reguł oraz dalszej walidacji: [M4](etapy/M4-telemetria.md). Wykrywanie jest regułowe i sekwencyjne; zaproponowany Isolation Forest nie jest jeszcze wytrenowany ani wdrożony. Nie jest to zastępstwo kontroli uprawnień.

Źródła konfiguracji: [Keycloak — import realm](https://www.keycloak.org/server/importExport), [Keycloak — proxy](https://www.keycloak.org/server/hostname), [OAuth2-Proxy — opcje](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/).
