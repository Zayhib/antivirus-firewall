import pytest
import os
import sys

# Configuration pytest
def pytest_configure(config):
    """Configuration globale des tests"""
    # Ajouter le dossier src au PYTHONPATH pour les imports
    src_dir = os.path.join(os.path.dirname(__file__), '..', 'src')
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    
    # Configuration des markers personnalisés
    config.addinivalue_line(
        "markers", "performance: Tests de performance (peuvent être lents)"
    )
    config.addinivalue_line(
        "markers", "integration: Tests d'intégration nécessitant plusieurs composants"
    )
    config.addinivalue_line(
        "markers", "slow: Tests lents (> 10 secondes)"
    )

def pytest_collection_modifyitems(config, items):
    """Modifier la collection des tests"""
    # Ajouter automatiquement le marker 'slow' aux tests de performance
    for item in items:
        if "performance" in item.name.lower() or "1000" in item.name:
            item.add_marker(pytest.mark.slow)
        if "comprehensive" in item.name.lower():
            item.add_marker(pytest.mark.integration)

@pytest.fixture(scope="session")
def test_data_dir():
    """Répertoire contenant les données de test"""
    return os.path.join(os.path.dirname(__file__), 'test_data')

@pytest.fixture(scope="session") 
def ensure_test_directories():
    """S'assurer que les répertoires nécessaires existent"""
    test_dirs = ['logs', 'data', 'quarantine', 'test_files']
    
    for dir_name in test_dirs:
        os.makedirs(dir_name, exist_ok=True)
    
    yield
    
    # Cleanup après tous les tests
    import shutil
    for dir_name in ['test_files']:
        if os.path.exists(dir_name):
            shutil.rmtree(dir_name, ignore_errors=True)