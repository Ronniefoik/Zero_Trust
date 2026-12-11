# M2 — model zagrożeń i projekt

**Status:** projekt techniczny Sebastiana do uzgodnienia z zespołem; nie jest potwierdzeniem wdrożenia. Ogólna architektura zespołu: `../../M2-architektura-i-ryzyka.md`.

## Granice zaufania i zasoby

Przeglądarka → brama TLS/OIDC → BFF → prywatny kanał → API; osobno IdP i kolektor. Zasoby: konto/sesja, dostęp do API, dane aplikacji, klucze, certyfikaty i integralność audytu. Napastnik może mieć skradzioną sesję, konto `user`, dostęp do sieci klienta lub możliwość wysyłania nagłówków i danych do aplikacji. Host i administratorzy są oddzielną granicą zaufania; współdzielona sieć Compose nie zapewnia izolacji wszystkich usług.

Ryzyko przed zabezpieczeniami: prawdopodobieństwo P i skutek S w skali 1–3, wynik P×S; 1–2 niskie, 3–4 średnie, 6–9 wysokie. Ocena jakościowa do ponownego przeglądu po integracji.

| Zagrożenie | P×S | Zabezpieczenie / ograniczenie | Dowód dla odbioru |
|---|---:|---|---|
| Kradzież JWT/ciasteczka i przejęcie sesji | 3×3=9 | TLS, 5-minutowy token, HttpOnly/Secure, MFA; token poza `localStorage` | test wygaśnięcia, brak tokena w logach, opis ograniczeń wylogowania |
| Eskalacja `user` do `admin` | 2×3=6 | JWKS, issuer, audience, czas i rola niezależnie w API | `user` dostaje 403, `admin` sukces, niezmienne uprawnienia przy manipulacji nagłówkiem |
| Ominięcie proxy / nieautoryzowany dostęp | 3×3=9 | prywatna sieć, firewall, mTLS/tunel, żadnych publicznych portów API | próba połączenia z niedozwolonego hosta i bez certyfikatu |
| Podmieniony, nieadresowany lub wygasły JWT | 2×3=6 | walidacja podpisu/algorytmu, `iss`, `aud`, `exp`, `nbf` | osobne testy 401, w tym zła wartość `aud` |
| Kradzież sekretu lub klucza | 2×3=6 | menedżer sekretów, ACL, rotacja, niedrukowanie sekretów | skan repozytorium i przegląd dostępu |
| Tokeny/dane osobowe w logach | 2×3=6 | minimalizacja u źródła, dozwolone pola, kontrola uprawnień | sprawdzenie surowych i zbiorczych logów na danych testowych |
| Utrata lub zmiana logów | 2×2=4 | kolejka, retencja, kopie, ograniczenie zapisu i integralność | próba awarii i odtworzenia; jeszcze do wdrożenia |
| Pominięta anomalia lub nadmiar alertów | 3×2=6 | walidacja na oznaczonych przypadkach, przegląd przez człowieka | Precision, Recall, F1, liczba FP i opis pominięć |

Ryzyko rezydualne pozostaje nieoszacowane ilościowo do czasu testów. Szczególnie krytyczne: sam podpis JWT nie zapewnia natychmiastowej blokady już wydanego tokena, a poprawna sesja proxy nie zwalnia API z weryfikacji tokena.

## Decyzje projektowe

- **IdP:** Keycloak, realm `zero-trust`, role `user`/`admin`; docelowy issuer `https://id.localtest.me:8443/realms/zero-trust`, audience `zero-trust-api`, claim `roles`. Wymagane potwierdzenie tokena i integracji po starcie.
- **Proxy:** Nginx terminujący TLS 1.2+, przekazuje IdP `/realms/` i `/resources/`, pozostałe ścieżki do OAuth2-Proxy; ten stosuje OIDC Authorization Code + PKCE S256 i nie przepuszcza ruchu bez sesji. Nginx nadpisuje nagłówki tożsamości oraz `request_id`. Konfiguracja demo tylko na loopback.
- **Sesje:** JWT 300 s, idle SSO 900 s, maks. SSO 3600 s, rotacja refresh tokena, wymagane TOTP dla obu kont testowych. Ciasteczko bramy 5 min, `HttpOnly`, `Secure`, `SameSite=Lax`. Lokalny sign-out nie kończy SSO; błyskawiczne globalne unieważnienie pozostaje otwarte.
- **Sekrety:** w demo generowane w zabezpieczonym folderze Dokumentów, montowane pojedynczo do kontenerów. W środowisku docelowym Vault/zarządzane sekrety, polityki dostępu, audyt i rotacja; klucz prywatny certyfikatu w menedżerze/PKI. Samopodpisany certyfikat wyłącznie dla demo.
- **Agregator:** lekki kolektor Node.js + SQLite; IdP/proxy z logów plikowych, aplikacja/API przez JSON/JSONL. Produkcyjnie trzeba dodać ochronę i integralność transportu, kolejkę, rotację, retencję i dostęp według ról.
- **Analiza:** aktualnie detektor sekwencji i reguły progowe, opcjonalny przyszły Isolation Forest na oknach cech (liczby logowań, 401/403, zmiany IP/UA i sekwencje). Model wymaga bezpiecznego zbioru uczącego, oceny na oddzielonych czasowo danych i kalibracji progu. Szczegóły [M4](M4-telemetria.md).

## Proponowany kontrakt logu i korelacji

`timestamp` w UTC ISO 8601; `service` (`idp`, `proxy`, `application`, `api`); `event_type`; `user_id` jako pseudonim albo null; `role`; `source_ip`; `endpoint` bez query; `status_code`; `method`; `request_id`; opcjonalnie wejściowy `user_agent` haszowany przez kolektor. Pola mogą być puste tam, gdzie źródło ich nie zna. Nie ma haseł, tokenów, cookies ani treści żądań. Nginx tworzy nowy identyfikator na brzegu i przekazuje go dalej; nie jest on dowodem tożsamości. IdP nie zawsze udostępnia identyczny `request_id` i User-Agent — brak bezpośredniej korelacji oznaczyć jako ograniczenie.

Kontrakt jest **propozycją do uzgodnienia**, a nie poświadczeniem, że Adam i Ronnie go zaakceptowali.
