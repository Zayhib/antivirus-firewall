"""
Tests complets pour CyberSec Antivirus + Firewall

Ce package contient des tests exhaustifs couvrant tous les aspects :
- Détection EICAR (cas positifs)
- Fichiers sains (cas négatifs) 
- Fichiers corrompus (gestion d'erreurs)
- Permissions refusées (exception handling)
- Performance (scan 1000+ fichiers < 30s)
- Intégration CLI complète
- Monitoring firewall en temps réel

Structure des tests:
- test_comprehensive_antivirus.py: Tests antivirus exhaustifs
- test_firewall_comprehensive.py: Tests firewall complets
- test_integration_complete.py: Tests d'intégration CLI
- conftest.py: Configuration et fixtures pytest

Utilisation:
    # Tests complets
    pytest tests/
    
    # Tests spécifiques avec performance
    pytest tests/test_comprehensive_antivirus.py::TestComprehensiveAntivirus::test_performance_1000_files
    
    # Exclure tests lents
    pytest tests/ -m "not slow"
    
    # Tests d'intégration seulement
    pytest tests/ -m integration
    
    # Avec couverture de code
    pytest tests/ --cov=src --cov-report=html
"""

__version__ = '1.0.0'