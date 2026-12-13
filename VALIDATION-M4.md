# Walidacja integracji ML i telemetrii — 12 grudnia 2026 r.

Zakres: przeniesienie analityki i danych z `ZeroTrustLocalAPI`, rozbudowa obecnego kolektora oraz administracyjne widoki alertów i metryk. Keycloak, OAuth2-Proxy, Redis, BFF, FastAPI, JWT i mTLS pozostają podstawą systemu. Testy wykonano w osobnym projekcie Docker `zt-ml-smoke`, z nowymi sekretami i wolumenami, bez zmian w innych uruchomionych projektach.

## Testy automatyczne

- **25 testów Pythona — zaliczone.** Obejmują dotychczasowe JWT, role, HTTPS/JWKS, mTLS i CSRF oraz nową analitykę: rozłączność danych, poprawność cech i progu, brakujące identyfikatory, jakość czasu, zdarzenia poza kolejnością, trwały postęp, wycofanie transakcji po błędzie, zmianę źródła, administracyjne endpointy oraz 503 przy niedostępności danych.
- **12 testów Node.js — zaliczone.** Obejmują normalizację, reguły, odbiór zdarzeń, cztery źródła, trwałe pozycje odczytu, niepełne linie, wymianę i ponowny zapis pliku, wycofanie pozycji przy błędzie, pseudonimizację celu logowania, jawną migrację starej bazy i flagę poprawności czasu.
- Konfiguracja Compose i kontrola białych znaków w zmianach: poprawne.

## Próba z rzeczywistymi usługami

Polecenie `scripts/smoke_stack.py --disposable-realm --check-analytics` wykonano w tymczasowej domenie Keycloak. Próba generuje pięć rzeczywistych nieudanych logowań dla nieistniejącego konta demonstracyjnego; nie wstrzykuje gotowego alertu do bazy.

| Scenariusz | Zaobserwowany wynik |
|---|---|
| Logowanie obu ról z TOTP | Poprawny przepływ OIDC, konfiguracja lub użycie TOTP |
| Odczyt danych dla obu ról | 200 |
| Potwierdzenie `ALT-001` | `user`: 403; `admin`: 200 |
| Nowe widoki `/api/security-alerts` i `/api/metrics` | `user`: 403; `admin`: 200 |
| Błędy logowania Keycloak | Widoczny alert regułowy i alert Gaussian Naive Bayes |
| Ochrona CSRF i wylogowanie | Odmowa bez CSRF, wylogowanie bramy i potwierdzone zakończenie SSO |
| Restart kolektora i analityki | Przed i po: 123 zdarzenia, 5 punktowanych błędów logowania, 1 alert regułowy i ten sam alert ML |
| Zatrzymanie analityki | Po wygaśnięciu aktualności stanu kontrolowane 503 `analytics_unavailable` |
| Ponowne uruchomienie analityki | Metryki administratora ponownie dostępne z kodem 200 |
| Końcowy test flagi czasu | 10 poprawnie datowanych błędów IdP, 10 punktowanych zdarzeń, 2 alerty ML, brak zaległości |
| Montowania i porty | Kolektor tylko do odczytu dla API/ML, baza ML tylko do odczytu dla API, brak nowych portów hosta |
| Kontrola logów | W czterech źródłach nie znaleziono wygenerowanych haseł, współdzielonych sekretów, sekretów TOTP ani JWT |

Porównanie po restarcie wykonano bez generowania nowego ruchu aplikacyjnego, po dwóch cyklach odczytu. Stan analityki obejmował ten sam identyfikator ostatniego zdarzenia i te same identyfikatory alertów. Kolejne testy logowania naturalnie zwiększają te liczniki; 123 nie jest oczekiwaną stałą systemu.

Na potrzeby stabilnego startu poprawiono rozwiązywanie nazwy kontenera OAuth w Nginx: nazwa jest rozwiązywana przy żądaniu przez DNS Dockera. Dzięki temu chwilowa niedostępność OAuth2-Proxy nie blokuje startu Nginx i udostępnienia metadanych Keycloak. Nie zmieniono przepływu uwierzytelniania ani uprawnień.

## Ocena na danych syntetycznych

Wersja modelu: `gnb-v1-454af542c308bf96`; próg: **0,65**. Trening: 20 przykładów; bieżąca walidacja: 12 nowych wektorów cech, bez pokrycia z treningiem.

| Miara | Wynik |
|---|---:|
| TP / FP / TN / FN | 6 / 0 / 5 / 1 |
| Accuracy | 91,67% |
| Precision | 100,00% |
| Recall | 85,71% |
| F1 | 92,31% |

Oryginalny zbiór walidacyjny miał 11 z 12 przykładów wspólnych z treningiem i nie jest używany do powyższej oceny. Nowy zbiór nadal jest mały i ręcznie przygotowany; brak pokrycia wektorów nie oznacza niezależności statystycznej ani reprezentatywności. Nie porównujemy tych procentów ze starą paczką jako dowodu poprawy modelu. Wynik modelu nie jest skalibrowanym prawdopodobieństwem ataku.

Wyniki maszynowe i opis danych: [evaluation.json](datasets/login-anomalies/v1/evaluation.json), [opis danych](datasets/login-anomalies/v1/README.md).

## Granice potwierdzenia

Nie obejmuje to gotowego interfejsu Adama, odbioru środowiska zespołu, Windows/PowerShell, rzeczywistej chmury, trwałego biznesowego stanu aplikacji, automatycznego uczenia ani produkcyjnej skuteczności detekcji. Potrzebne są rzeczywiste, niezależnie oznaczone dane, pomiar fałszywych alarmów w czasie, retencja, odporne dostarczanie oraz procedury migracji modeli.

Tymczasowe kontenery, wolumeny i wygenerowane sekrety testowe są usuwane po walidacji. Raport nie zawiera haseł, tokenów, kodów TOTP ani surowych logów.
