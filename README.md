# Zero Trust dla hybrydowej aplikacji biznesowej

Materiały na przegląd architektury i ryzyka: [M2 — architektura, przepływ danych, zagrożenia i backlog](M2-architektura-i-ryzyka.md).

## Cel i zakres

Celem projektu jest zapewnienie bezpiecznego dostępu użytkowników do usługi rozproszonej między siecią lokalną a chmurą.

Architektura referencyjna: **klient → brama tożsamości OIDC → reverse proxy → aplikacja → API lokalne → telemetria**. Zdarzenia z komponentów trafiają do centralnego systemu logowania i analizy.

Minimalny działający prototyp (MVP) obejmuje dwie role użytkowników, uwierzytelnienie, autoryzację API, bezpieczne kanały, centralne logowanie oraz demonstrację odmowy dostępu. Wymagania bezpieczeństwa obejmują zasadę najmniejszych uprawnień, segmentację, obsługę sekretów, kontrolę sesji i logów oraz MFA, jeśli pozwala na to środowisko. Analiza ML ma wykrywać nietypowe próby logowania lub korelować sekwencje zdarzeń.

Kryteria odbioru: działający system, scenariusze pozytywne i negatywne dostępu, alert logowania oraz dowody testów.

## Podział odpowiedzialności

| Osoba | Rola | Główna odpowiedzialność | Kryterium odbioru |
| --- | --- | --- | --- |
| Ronnie | Developer i architekt | Architektura, API lokalne i sieć hybrydowa | Działające API z autoryzacją i bezpiecznym połączeniem |
| Sebastian | Security i telemetria | Tożsamość, brama dostępu, logi i analiza anomalii | Działające logowanie, centralne logi i alert anomalii |
| Fabian | Tester i CI/CD | Testy, ich automatyzacja i dowody odbioru | Powtarzalne testy dostępu i udokumentowane wyniki |
| Adam | Frontend developer | Interfejs, sesja i integracja aplikacji z API | Działające logowanie, widoki dla ról i obsługa odmowy dostępu |
| Adrian | Lider i CI/CD | Koordynacja, integracja i środowisko | Powtarzalne uruchomienie i zintegrowany pipeline |

## Ronnie: developer i architekt

- Zaprojektować i udokumentować architekturę oraz przepływ danych między komponentami; uzgodnić z zespołem kontrakty API, tokenów JWT i logów.
- Zaimplementować w API lokalnym endpoint odczytu dla roli podstawowej oraz operację administracyjną dla roli uprzywilejowanej. API niezależnie weryfikuje podpis JWT, ważność, wymagane pola i uprawnienia, nie ufając ślepo proxy.
- We współpracy z Sebastianem zestawić szyfrowane połączenie między aplikacją a siecią lokalną, np. WireGuard, Tailscale, Cloudflare Tunnel lub mTLS z rotowanymi certyfikatami.
- Odizolować API w wydzielonej sieci, np. VLAN lub sieci kontenerowej z regułami firewalla, dopuszczając ruch wyłącznie od wskazanej aplikacji lub proxy na wskazanym porcie.
- Bezpiecznie obsługiwać sekrety lokalne i emitować ustrukturyzowane logi JSON dla zezwoleń i odmów dostępu. Wspierać integrację komponentów i modułu analizy anomalii.

## Sebastian: security i telemetria

- Skonfigurować dostawcę OIDC, np. Keycloak, Authentik lub Entra ID; utworzyć dwie role i konta testowe. Ustawić krótki czas życia tokenów oraz politykę wygasania i unieważniania sesji; jeśli środowisko pozwala, włączyć MFA, np. TOTP.
- Skonfigurować reverse proxy, np. Nginx, Traefik lub Envoy z OAuth2-Proxy, wymuszające HTTPS/TLS i odrzucające nieautoryzowany ruch przed aplikacją.
- Ustalić bezpieczne przechowywanie sekretów i certyfikatów, np. w Vault, Docker Secrets lub zarządzanych sekretach chmurowych; nie umieszczać ich w repozytorium. Wspierać przegląd bezpieczeństwa API, sesji i środowiska.
- Wdrożyć agregator, np. Grafana Loki z Promtail, ELK/OpenSearch lub lekki kolektor z bazą, zbierający ujednolicone zdarzenia z IdP, proxy, aplikacji i API.
- Zapewnić spójne znaczniki czasu i pola użytkownika, maskowanie danych wrażliwych oraz brak haseł i pełnych tokenów JWT w logach.
- Zbudować moduł analizy anomalii, np. w Pythonie z Isolation Forest lub detektorem sekwencji, analizujący nietypowe logowania, serie 401/403, zmiany IP lub User-Agent i kolejność wywołań API. Generować czytelny alert, np. w dashboardzie, przez webhook lub e-mail.

## Fabian: tester i CI/CD

- Przygotować plan i powtarzalne testy, np. pytest, Postman/Newman lub skrypty curl, obejmujące poprawne logowanie i dostęp dla obu ról, odmowę dostępu do zasobu uprzywilejowanego (403) oraz odrzucenie brakującego, wygasłego lub zmodyfikowanego tokena (401).
- Sprawdzić segmentację, próbując połączyć się bezpośrednio z API lokalnym z pominięciem proxy lub tunelu.
- Zautomatyzować testy i uruchamiać je w pipeline we współpracy z Adrianem; uwzględnić scenariusze interfejsu przekazane przez Adama.
- Przygotować dane i skrypt generujący nietypowe logowania oraz wywołujący alert modułu Sebastiana. Zebrać wyniki testów, logi i zrzuty ekranu jako dowody odbioru.

## Adam: frontend developer

- Zaprojektować i zbudować lekki interfejs webowy z widokami i zasobami dostosowanymi do obu ról.
- Zintegrować logowanie OIDC przez Authorization Code Flow z PKCE, wylogowanie i obsługę wygasłej sesji.
- Zintegrować aplikację z API lokalnym, przekazywać wymagany kontekst tożsamości i odpowiedni token JWT oraz dodawać identyfikator korelacji `request_id` do każdego żądania.
- Obsłużyć stany ładowania, błędy połączenia oraz odpowiedzi 401 i 403, w tym czytelny ekran odmowy dostępu do operacji uprzywilejowanej.
- We współpracy z Sebastianem zadbać o bezpieczeństwo sesji: stosować bezpieczne ciasteczka `HttpOnly`, `Secure` i `SameSite` lub wzorzec BFF; nie przechowywać wrażliwych tokenów w `localStorage`.
- Emitować uzgodnione zdarzenia aplikacyjne bez haseł i pełnych tokenów. Przygotować podstawowe testy przepływów interfejsu i przekazać Fabianowi scenariusze do testów integracyjnych.
- Opisać konfigurację i uruchomienie frontendu oraz przygotować jego część demonstracji.

## Adrian: lider i CI/CD

- Koordynować pracę zespołu, terminy i uzgodnienia dotyczące kontraktów między komponentami.
- Przygotować i utrzymywać pipeline CI/CD, integrując w nim testy Fabiana.
- Zapewnić wspólne repozytorium, powtarzalne uruchomienie, np. Docker Compose lub skrypty IaC, oraz konfigurację zmiennych środowiskowych i integrację komponentów.
- Wspierać bezpieczną konfigurację sekretów w środowisku i pipeline. Prowadzić dokumentację uruchomienia.
- Zebrać materiały od zespołu, w tym dowody testów Fabiana, oraz przygotować raport odbiorowy i prezentację końcową.

## Ustalenia zespołu przed rozpoczęciem prac

Ronnie prowadzi uzgodnienie i zapisanie trzech kontraktów z osobami odpowiedzialnymi za poszczególne komponenty:

1. **Token JWT i role:** dokładne nazwy dwóch ról, np. `user` i `admin`, oraz pole (claim), w którym IdP je przekazuje. Kontrakt uzgadniają Ronnie, Sebastian i Adam.
2. **API lokalne:** lista dwóch lub trzech endpointów, np. `GET /api/data` dla obu ról i `POST /api/admin/action` tylko dla roli uprzywilejowanej. Kontrakt uzgadniają Ronnie i Adam, a Fabian wykorzystuje go w testach.
3. **Schemat logów JSON:** wspólny format zdarzeń, np. `timestamp`, `service`, `user_id`, `role`, `source_ip`, `endpoint`, `status_code` i `request_id`. Ronnie, Sebastian i Adam uzgadniają format, aby Sebastian mógł budować analizę na danych testowych przed pełną integracją.

Podane nazwy ról, endpointy i technologie są przykładami do wspólnego uzgodnienia, a nie gotowymi decyzjami implementacyjnymi.
