# M1 — założenia bezpieczeństwa i telemetrii

**Status:** opracowanie wstępne; nazwy ról, kontrakt i przeznaczenie zasobów wymagają zatwierdzenia przez zespół. Nie sugerują konkretnej dziedziny biznesowej.

## Podstawowe wymagania

1. Dostęp przez HTTPS, uwierzytelnienie OIDC, Authorization Code + PKCE, bez haseł przechowywanych przez aplikację. MFA TOTP dla kont demonstracyjnych, jeśli środowisko to umożliwia.
2. Najmniejsze uprawnienia, oddzielna kontrola roli w API dla każdego żądania i brak bezpośredniego publicznego dostępu do API. Token sprawdzany przez API niezależnie od proxy.
3. Krótkie tokeny i sesje, bezpieczne ciasteczka `Secure`, `HttpOnly`, `SameSite` oraz brak tokenów w `localStorage` i logach. Określić ograniczenia unieważniania tokenów offline.
4. Sekrety, klucze i certyfikaty poza repozytorium, z ograniczonym dostępem, rotacją i kontrolą wygaśnięcia. Połączenie z API przez mTLS lub tunel.
5. Zdarzenia audytowe z IdP, proxy, aplikacji i API z czasem UTC oraz `request_id`, bez haseł, pełnych JWT i cookies. Kontrolowany dostęp do logów i retencja.
6. Wykrywanie anomalii, zrozumiałe alerty, testy negatywne 401/403, pomiar jakości na oznaczonych danych i możliwość przeglądu przez człowieka.

## Wstępne wybory

| Obszar | Wybór | Uzasadnienie |
|---|---|---|
| OIDC | Keycloak | Samodzielnie hostowany, dostępny w kontenerze, obsługuje role, OIDC i TOTP. |
| Brama | Nginx + OAuth2-Proxy | Rozdziela zakończenie TLS i sesję OIDC od przyszłej aplikacji. |
| Monitoring | Lekki kolektor Node.js + SQLite | Mały próg wejścia w demo; integracja przez JSON/JSONL. |
| AI/ML | Docelowo porównać Isolation Forest na zagregowanych oknach z regułami | Nie wymaga etykiet do treningu, lecz potrzebuje reprezentatywnej próbki i osobnego testu; obecnie gotowy jest tylko detektor reguł/sekwencji. |

## Role

| Rola | Uprawnienia proponowane w docelowym API |
|---|---|
| `user` | Odczyt zasobu podstawowego, np. `GET /api/data`. |
| `admin` | Odczyt oraz operacja uprzywilejowana, np. `POST /api/admin/action`. |

Przykładowe ścieżki pozostają do ustalenia. Aktualne API Ronniego ma niezależne role `audytor`/`operator`; nie są jeszcze mapowane na role Keycloak.

## Wstępne zagrożenia

Przejęcie hasła lub tokena; eskalacja roli; obejście proxy i tunelu; podszycie przez nagłówki; ujawnienie sekretów lub logów; modyfikacja logów; utrata danych telemetrycznych; błędna konfiguracja TLS/sesji; fałszywe i przeoczone alerty. Model, ocena ryzyka i propozycje testów są w [M2](M2-projekt.md).
