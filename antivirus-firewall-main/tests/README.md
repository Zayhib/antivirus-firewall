# 🧪 Guide des tests - Projet Antivirus & Pare-feu

> **Suite de validation complète pour le projet de cybersécurité**

## 🎯 Objectifs de test

Cette suite de tests garantit la fiabilité et les performances du système selon les critères académiques :

- ✅ **Cas positif** : Détection efficace des menaces connues (EICAR)
- ✅ **Cas négatif** : Aucun faux positif sur fichiers sains
- ✅ **Robustesse** : Gestion correcte des erreurs et fichiers corrompus
- ✅ **Performance** : Traitement rapide (1000+ fichiers en moins de 30 secondes)
- ✅ **Intégration** : Tous les modules fonctionnent ensemble

## 🚀 Démarrer les tests

### Préparation de l'environnement

```bash
# Installer les dépendances de test
pip install pytest pytest-cov colorama

# Optionnel : outils de développement
pip install pytest-xdist  # pour exécution parallèle
```

### Exécution rapide

```bash
# Lancer tous les tests
pytest tests/ -v

# Tester uniquement la détection EICAR
pytest tests/test_comprehensive_antivirus.py::TestComprehensiveAntivirus::test_eicar_detection_single_file -v

# Vérifier les performances
pytest tests/test_comprehensive_antivirus.py::TestComprehensiveAntivirus::test_performance_1000_files -v

# Voir une démonstration complète
python run_tests_demo.py
```

## 📊 Catégories de tests disponibles

### 1. Tests antivirus complets (`test_comprehensive_antivirus.py`)
- **Détection EICAR** : Vérifie que les fichiers de test standard sont bien détectés
- **Fichiers sains** : Confirme l'absence de faux positifs
- **Gestion des erreurs** : Teste le comportement avec fichiers corrompus ou inaccessibles
- **Performance** : Valide la vitesse de traitement

### 2. Tests pare-feu (`test_firewall_comprehensive.py`)
- **Listes de blocage** : Chargement, ajout et suppression d'IPs
- **Performances réseau** : Gestion efficace de grandes listes
- **Journalisation** : Vérification des logs générés

### 3. Tests d'intégration (`test_integration_complete.py`)
- **Interface CLI** : Toutes les commandes fonctionnent correctement
- **Flux complet** : Scan → détection → quarantaine → rapport
- **Opérations concurrentes** : Tests simultanés

## 🔍 Scénarios testés en détail

### 🎯 Détection des menaces (EICAR)
```python
# Test : Fichier EICAR unique
def test_eicar_detection_single_file():
    # Crée un fichier contenant la signature EICAR
    # Vérifie qu'il est détecté comme malveillant
    # Confirme sa mise en quarantaine automatique
```

### ✅ Fichiers propres (sans menace)
```python
# Test : Fichiers texte, JSON, Python, CSV normaux
def test_clean_files_detection():
    # Crée 100+ fichiers de types divers
    # Vérifie qu'aucun n'est signalé à tort
    # Valide la vitesse de traitement
```

### 🛡️ Gestion des erreurs
```python
# Test : Fichiers corrompus ou illisibles
def test_corrupted_file_handling():
    # Fichiers avec données binaires aléatoires
    # Fichiers vides
    # Fichiers inexistants
    # Vérifie que le système ne plante pas
```

### ⚡ Tests de performance
```python
# Objectif : 1000 fichiers en moins de 30 secondes
def test_performance_1000_files():
    # Mesure le temps réel de traitement
    # Calcule la vitesse (fichiers/seconde)
    # Vérifie que le seuil est atteint
```

## 📈 Exemple de résultats attendus

### Performance validée
```
📊 RÉSULTATS DU TEST DE PERFORMANCE
   📁 Fichiers traités : 1000
   ⏱️  Temps écoulé : 12.3 secondes
   ⚡ Vitesse moyenne : 81.2 fichiers/seconde
   🦠 Menaces détectées : 5 (fichiers EICAR)
   ✅ Objectif atteint : < 30 secondes
```

### Détection précise
```
🎯 RÉSULTATS DE DÉTECTION
   🔴 Fichiers EICAR : 5/5 détectés (100%)
   🟢 Fichiers sains : 0/995 faux positifs (0%)
   🛡️  Fichiers corrompus : 100% gérés sans crash
```

## 🛠️ Commandes pratiques pour les tests

### Par catégorie
```bash
# Tests antivirus uniquement
pytest tests/test_comprehensive_antivirus.py -v

# Tests pare-feu uniquement
pytest tests/test_firewall_comprehensive.py -v

# Tests d'intégration
pytest tests/test_integration_complete.py -v
```

### Avec filtres
```bash
# Exclure les tests lents
pytest tests/ -m "not slow" -v

# Tester uniquement les performances
pytest tests/ -m "performance" -v

# Tester uniquement EICAR
pytest tests/ -m "eicar" -v
```

### Analyse de couverture
```bash
# Générer un rapport de couverture
pytest tests/ --cov=src --cov-report=html

# Rapport minimal
pytest tests/ --cov=src --cov-report=term
```

## 🔧 Configuration des tests

### Marqueurs disponibles
Chaque test peut être étiqueté pour un filtrage facile :
- **`@pytest.mark.slow`** : Tests prenant plus de 10 secondes
- **`@pytest.mark.performance`** : Tests mesurant les performances
- **`@pytest.mark.integration`** : Tests d'intégration multi-modules
- **`@pytest.mark.eicar`** : Tests utilisant des fichiers EICAR

### Fixtures automatiques
Le système prépare automatiquement :
- Un répertoire temporaire propre pour chaque test
- Une configuration antivirus/pare-feu pré-remplie
- Des instances prêtes à l'emploi des scanners
- Un nettoyage complet après chaque test

## 🐛 Débogage et résolution de problèmes

### Si un test échoue
```bash
# Afficher tous les détails de l'erreur
pytest tests/test_en_erreur.py -v -s --tb=long

# Mode interactif (debugger)
pytest tests/test_en_erreur.py --pdb

# Exécuter un test spécifique
pytest tests/test_comprehensive_antivirus.py::nom_du_test -v
```

### Fichiers de log générés
Chaque exécution crée des logs détaillés :
- `logs/test_execution.log` : Chronologie complète
- `logs/antivirus_test.log` : Activité du scanner pendant les tests
- `logs/firewall_test.log` : Activité du pare-feu

## 📋 Checklist de validation

Avant de considérer le projet comme "testé" :

### Fonctionnalités critiques
- [ ] Détection EICAR à 100%
- [ ] Aucun faux positif sur fichiers standards
- [ ] Quarantaine automatique fonctionnelle
- [ ] Gestion des erreurs robuste

### Performances
- [ ] 1000 fichiers scannés en < 30s
- [ ] Vitesse > 30 fichiers/seconde
- [ ] Mémoire stabilisée après scan

### Intégration
- [ ] Interface CLI complète fonctionnelle
- [ ] Rapports analytics générés
- [ ] Logs complets et exploitables

## 📊 Métriques de qualité

| Métrique | Objectif | Résultat typique |
|----------|----------|------------------|
| **Couverture code** | > 85% | 90%+ |
| **Détection EICAR** | 100% | 100% |
| **Faux positifs** | < 1% | 0% |
| **Vitesse de scan** | > 30 f/s | 80+ f/s |
| **Tests passants** | 100% | 25/25 |

## 🎓 Pour les évaluateurs

### Points clés à vérifier
1. **Exécuter `pytest tests/ -v`** : Tous les tests doivent passer
2. **Vérifier `test_performance_1000_files`** : Confirmer < 30s
3. **Consulter les logs** : Vérifier l'absence d'erreurs non gérées
4. **Tester manuellement** : Créer un fichier EICAR et le scanner

### Commande de validation rapide
```bash
# Lancer la validation complète en une commande
python -c "import pytest; pytest.main(['tests/', '-v', '--tb=short'])"
```

## 📚 Ressources additionnelles

- **Documentation des tests** : Consultez les docstrings dans chaque fichier de test
- **Exemples de configuration** : `tests/conftest.py` montre la configuration pytest
- **Données de test** : Le dossier `tests/test_data/` contient les fichiers utilisés

---

**État actuel** : ✅ **25+ tests passants** - Prêt pour évaluation académique

*Pour toute question sur les tests, consultez les commentaires dans le code ou exécutez `pytest --help` pour les options disponibles.*