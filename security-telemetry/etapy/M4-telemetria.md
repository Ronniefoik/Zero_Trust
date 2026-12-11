# M4 — telemetria, anomalie i pomiar jakości

**Stan:** napisano kolektor, normalizację, reguły detekcji, konsolowy widok alertów, syntetyczny zbiór testowy i testy lokalne. Kontenery, rzeczywiste IdP, nowa aplikacja i API nie zostały razem uruchomione. **Nie ma wytrenowanego modelu ML** — poniższe wyniki dotyczą detektora regułowego.

## Przepływ zdarzeń

| Źródło | Przygotowany sposób | Pozostałe warunki |
|---|---|---|
| Keycloak | plik JSON `keycloak.log`, ekstrakcja wybranych pól `org.keycloak.events` | potwierdzić faktyczny format i TOTP po starcie; nie każdy wpis ma `request_id` lub User-Agent |
| Nginx | JSONL z czasem, IP, statusem i `request_id`, bez URI i query | potwierdzić zapis wolumenu i pobieranie po starcie |
| Aplikacja web/BFF | HTTP `/events` albo `ship-jsonl.js` dla pliku JSONL | Adam musi emitować zdarzenia i przyłączyć je do kolektora |
| Lokalne API | `ship-jsonl.js`, mapowanie `event`, `actor`/`principal` do wspólnego schematu | uruchomić most po starcie API i zweryfikować rzeczywiste wpisy z Ronniem |

Czas jest przekształcany do UTC ISO 8601; brak lub błędna data jest zastępowana czasem przyjęcia, co może maskować błąd zegara źródła. Hosty muszą mieć zsynchronizowany czas. Kolektor przechowuje tylko wybrane pola; pomija query, a User-Agent zapisuje jako SHA-256. Dane w dozwolonych polach muszą być bez sekretów. Lokalny most nie ma trwałego checkpointu; restart lub awaria w trakcie partii może spowodować duplikaty. Logi jednego żądania z kilku źródeł mogą zostać policzone więcej niż raz. To wymaga deduplikacji, bezpiecznej transmisji, kontroli dostępu i retencji przed rzeczywistym wdrożeniem.

## Reguły i alertowanie

| Reguła | Wyzwalacz | Ograniczenia |
|---|---|---|
| `failure_burst` | ≥3 błędne logowania lub odpowiedzi 401/403 z jednego IP w 5 min | NAT, duplikaty i zwykłe pomyłki mogą powodować alarm; wolniejsze ataki mogą być przeoczone |
| `new_ip` | inne IP niż przy poprzednim logowaniu tego użytkownika | normalna zmiana sieci też daje alert; wymaga zgodnego `user_id` |
| `new_user_agent` | inny hash User-Agent przy kolejnym logowaniu | wymaga podania User-Agent przez źródło; IdP nie zawsze go dostarcza |
| `unexpected_sequence` | udana operacja admina bez udanego odczytu tego użytkownika w ostatnich 5 min | to tylko przykładowa hipoteza, a nie rzeczywista polityka biznesowa |

Identyczny typ alarmu dla tego samego podmiotu jest tłumiony przez 10 min. Alert zawiera czas, regułę, podmiot i opis. `docker compose exec -T telemetry node alerts.js` pokazuje do 100 ostatnich w JSON osobie z dostępem administracyjnym do środowiska. Demo nie wysyła e-maili ani webhooków i nie blokuje użytkownika. Nie udostępnia listy alertów zwykłej roli przez przeglądarkę.

## Metryki na oznaczonych danych

`telemetry/labeled-cases.json` zawiera 10 ręcznie przygotowanych, syntetycznych przypadków: 5 oznaczono jako podejrzane, 5 jako normalne. Jednostką jest cały przypadek, a wynik dodatni oznacza przynajmniej jeden alert. `node telemetry/evaluate.js` odtwarza każdy przypadek w osobnej bazie, liczy macierz pomyłek i wynik każdej próbki. [Wynik wykonania](metryki-syntetyczne.json).

| Miara | Wynik | Znaczenie |
|---|---:|---|
| TP | 4 | podejrzane z alertem |
| FP | 1 | normalna zmiana sieci z alertem |
| TN | 4 | normalne bez alertu |
| FN | 1 | dwa błędne logowania oznaczone jako atak nie osiągają progu trzech |
| Precision | 0,80 | TP / (TP + FP) |
| Recall | 0,80 | TP / (TP + FN) |
| F1 | 0,80 | 2 × Precision × Recall / (Precision + Recall) |
| Fałszywe alarmy | 1 | liczba przypadków FP, nie liczba alarmów na dzień |

To **mały zestaw demonstracyjny skonstruowany podczas implementacji**, podatny na stronniczość autora; 80% nie jest oceną skuteczności systemu w praktyce ani modelem ML. Przed odbiorem Fabian i Sebastian powinni niezależnie oznaczyć większy, zanonimizowany zbiór obejmujący rzeczywiste normalne zdarzenia i uzgodnione scenariusze ataków; podzielić go czasowo na część do kalibracji oraz niewidziany test, nie mieszać zdarzeń jednej sesji między nimi, ocenić osobno reguły i mierzyć liczbę FP na jednostkę czasu.

## Kierunek AI/ML

Proponowany Isolation Forest miałby korzystać z liczby błędów i odmów na okno, liczby IP/UA i wybranych cech sekwencji. Uczenie na danych zaufanych i reprezentatywnych, oddzielona w czasie ocena, odporność na zatruwanie danych, kalibracja progu i możliwość wyjaśnienia alertu wymagają opracowania. Dane do treningu, model i automatyczna integracja ML nie zostały przygotowane. Sam system reguł działa bez etapu treningu.

## Testy i ograniczenia

`node --test telemetry/collector.test.js` sprawdza normalizację, parser przykładowego IdP, cztery rodzaje sygnałów, brak alertu dla poprawnej kolejności oraz uwierzytelnienie przyjęcia zdarzeń HTTP. Ostatni test uruchamia lokalny kolektor i mosty JSONL, a następnie sprawdza przykładowe zdarzenia czterech źródeł. Przeszło sześć testów kolektora i sześć istniejących testów `local_api.py` (9.12.2026). Poprawiono przy tym warunek pierwszego alertu w `LoginMonitor`: poprzednia wartość domyślna czasu mogła stłumić pierwszy alert w pierwszych 60 sekundach czasu monotonicznego. Testy nie sprawdzają uruchomienia Keycloak, proxy, mTLS ani prawdziwych logów. Po instalacji środowiska sprawdzić czas źródeł, `request_id`, rolę i statusy na danych testowych, brak haseł/JWT/cookies w surowych i zbiorczych logach, widok alertu i zachowanie w razie awarii kolektora.
