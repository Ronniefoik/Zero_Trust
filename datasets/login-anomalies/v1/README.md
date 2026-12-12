# Dane demonstracyjne analizy logowań — wersja v1

Model Gaussian Naive Bayes i pierwotne dane pochodzą z przekazanej paczki `ZeroTrustLocalAPI` (11.12.2026), z plików `analytics.py` i `data/login_*.csv`. Przeniesiono algorytm, bez własnego IdP, bramy ani kolektora tej paczki.

- `train.csv`: 20 oryginalnych syntetycznych przykładów treningowych.
- `reference_validation.csv`: 12 oryginalnych przykładów, zachowanych wyłącznie jako materiał porównawczy. **11 z 12 występuje także w treningu**, więc ten plik nie jest używany do bieżącej oceny.
- `validation.csv`: 12 nowych, ręcznie opisanych syntetycznych przykładów bez wspólnych wektorów cech z treningiem; 5 normalnych i 7 podejrzanych. Przypadki obejmują brak identyfikatora użytkownika, błędy poza godzinami pracy oraz serie błędnych logowań.

Cechy: liczba nieudanych logowań z jednego IP w 60 sekund, liczba różnych rozpoznanych użytkowników w tym oknie, flaga czasu poza 06:00–22:00 UTC. Wartość `distinct_users_60s=0` oznacza brak rozpoznanych identyfikatorów, a nie brak prób. Brak identyfikatora nie jest zastępowany wspólnym użytkownikiem `null`.

Etykiety są scenariuszami demonstracyjnymi: np. trzy dzienne błędy nierozpoznanego użytkownika oznaczono jako zwykłe pomyłki, a analogiczne zdarzenie nocne jako podejrzane. Sama taka etykieta nie dowodzi rzeczywistego ataku. Zbiory przygotowano ręcznie, a ich rozłączność nie czyni ich reprezentatywnymi ani niezależnymi statystycznie.

Próg działania i oceny wynosi 0,65. Model nie jest automatycznie uczony na logach produkcyjnych. Wersja modelu uwzględnia skrót obu używanych plików, próg i parametry obliczeń. Brak wspólnych wektorów trening/walidacja jest sprawdzany podczas startu.

Ponowna ocena:

```sh
.venv/bin/python -m zero_trust.analytics
```

Wyniki należy raportować z liczebnością, macierzą pomyłek i informacją o danych syntetycznych. Przed oceną praktycznej skuteczności potrzebne są niezależnie oznaczone dane zespołu i rozdzielenie treningu oraz testu w czasie.
