# Dane demonstracyjne projektu

`telemetry.json` pochodzi z `ZeroTrustLocalAPI/data/telemetry.json`. Zawiera wyłącznie fikcyjne zasoby `HOST-01` i `DB-01`, nie pomiary urządzeń. FastAPI mapuje ich `status` na dotychczasowe pole odpowiedzi `stan` i zachowuje kontrakt `items` z polami `id`, `stan`, `segment`, `last_check`. Pole `last_check` oznacza czas przygotowania odpowiedzi demonstracyjnej.

Dane ML i opis ich pochodzenia oraz ograniczeń znajdują się w [login-anomalies/v1](login-anomalies/v1/README.md). Dane uruchomieniowe, bazy SQLite, sekrety i logi pozostają poza tym katalogiem.
