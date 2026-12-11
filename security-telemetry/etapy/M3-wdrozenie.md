# M3 — konfiguracja środowiska

**Stan:** przygotowano konfigurację i kod integracyjny. Instalacja i uruchomienie nie zostały potwierdzone: na komputerze opracowania nie wykryto Docker Desktop ani WSL, a aplikacja zespołu nie jest jeszcze dostępna. Poniższe punkty odróżniają gotowe pliki od odbioru.

| Wymaganie | Przygotowano | Co musi zostać sprawdzone / zrobione |
|---|---|---|
| Instalacja i konfiguracja IdP | `compose.yml`, import `identity/realm.json`, skrypt startowy | uruchomić Keycloak, sprawdzić import i discovery |
| Dwie role i konta | definicje `user`, `admin`, `test-user`, `test-admin` | zalogować oba konta i sprawdzić zawartość tokena bez ujawniania go w raporcie |
| Krótki JWT | `accessTokenLifespan=300` s | zmierzyć `iat`/`exp`, sprawdzić odmowę po upływie |
| Sesje i unieważnianie | SSO idle 15 min, max 60 min, rotacja refresh; sesja bramy 5 min | sprawdzić wygasanie; sign-out bramy i unieważnianie IdP nie są globalnym natychmiastowym odcięciem JWT/ciasteczka |
| MFA | `CONFIGURE_TOTP` dla obu kont | skonfigurować i sprawdzić TOTP; określić odzyskiwanie konta |
| Reverse proxy i TLS | konfiguracja Nginx/OAuth2-Proxy; `setup.ps1` tworzy testowy certyfikat | uruchomić, zaufać właściwemu certyfikatowi, sprawdzić TLS i brak obejścia |
| Odrzucenie nieuwierzytelnionych | brama kieruje ruch do OAuth2-Proxy, upstream bez portu hosta | test nieautoryzowanego dostępu i zachowania API 401/403 |
| Szyfrowany kanał do lokalnego API | projekt `gateway/api-mtls.conf.example`; istniejące API Ronniego ma tryb mTLS | zestawić właściwe CA, klient/serwer, DNS, firewall i API wspólnie z Ronniem; jeszcze nie połączono |
| Sekrety | jednorazowe losowe pliki poza repo, ACL, montowanie konkretnych plików | uruchomić skrypt, sprawdzić ACL; docelowo zarządzany magazyn, rotacja, PKI |
| Zbieranie logów | kolektor, konfiguracja plików IdP/proxy i adapter JSONL | po uruchomieniu sprawdzić przepływ z każdego źródła i brak danych wrażliwych |
| Początek analizy anomalii | `telemetry/collector.js` oraz testy | połączyć rzeczywiste źródła i potwierdzić alert |

Instrukcja uruchomienia: [README](../README.md). Podczas przeglądu M3 nie traktować demonstracyjnego `trusted_gateway` w `local_api.py` jako niezależnej weryfikacji JWT Keycloak — ta funkcja pozostaje po stronie integracji API.

## Proponowana procedura odbioru

1. Po instalacji Dockera i przygotowaniu certyfikatu wykonać kroki README, sprawdzić `docker compose ps` i dostęp tylko na lokalnym porcie 8443.
2. Otworzyć adres demo bez sesji: powinno nastąpić logowanie. Dla obu kont wykonać pierwszą konfigurację TOTP i udane logowanie; sprawdzić krótkie ważności.
3. Zweryfikować bez wypisywania tokena `iss`, `aud`, `roles`, `exp`; wygasły, błędnie podpisany i niewłaściwie adresowany token muszą być odrzucone docelowo przez API.
4. Po podłączeniu API i tunelu: sprawdzić dostęp przy poprawnym mTLS, odrzucenie bez certyfikatu oraz próbę bezpośrednią spoza sieci. Testy ról `user`/`admin` i 401/403 przeprowadzić z Fabianem.
5. Zatrzymać logowanie, a potem sprawdzić bezpieczeństwo logów i wygenerowanie alertu; zachować tylko bezpieczne dowody.
