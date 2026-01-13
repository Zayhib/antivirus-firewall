"""
Tests unitaires pour le module antivirus
Teste toutes les fonctionnalités du scanner antivirus

Ces tests vérifient:
- Chargement des signatures
- Calcul MD5 des fichiers  
- Détection de malwares
- Quarantaine des fichiers infectés
- Gestion d'erreurs
- Test avec fichier EICAR

"""

import os
import tempfile
import shutil
import pytest
import json
from unittest.mock import patch, MagicMock
from pathlib import Path

# Import des modules à tester
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.antivirus import AntivirusScanner, SignatureDatabase, ScanResult
from src.utils import calculate_md5_hash, EICAR_TEST_STRING, EICAR_MD5_HASH


class TestSignatureDatabase:
    """Tests pour la classe SignatureDatabase."""
    
    def setup_method(self):
        """Setup avant chaque test."""
        # Créer un répertoire temporaire
        self.temp_dir = tempfile.mkdtemp()
        self.signatures_file = os.path.join(self.temp_dir, 'test_signatures.txt')
        
        # Créer un fichier de signatures de test
        test_signatures = [
            "44d88612fea8a8f36de82e1278abb02f:EICAR-TEST-FILE",
            "5d41402abc4b2a76b9719d911017c592:Demo.Trojan.Hello", 
            "098f6bcd4621d373cade4e832627b4f6:Demo.Virus.Test",
            "# Ceci est un commentaire",
            "",  # Ligne vide
            "invalid_line_without_colon",
            "invalid_hash:Demo.Invalid.Hash"
        ]
        
        with open(self.signatures_file, 'w', encoding='utf-8') as f:
            f.write('\n'.join(test_signatures))
    
    def teardown_method(self):
        """Cleanup après chaque test."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_load_signatures_success(self):
        """Test le chargement réussi des signatures."""
        db = SignatureDatabase(self.signatures_file)
        
        # Vérifier que les bonnes signatures sont chargées
        assert db.get_signature_count() == 3  # 3 signatures valides
        assert db.check_signature(EICAR_MD5_HASH) == "EICAR-TEST-FILE"
        assert db.check_signature("5d41402abc4b2a76b9719d911017c592") == "Demo.Trojan.Hello"
        assert db.check_signature("nonexistent_hash") is None
    
    def test_load_signatures_file_not_found(self):
        """Test quand le fichier de signatures n'existe pas."""
        nonexistent_file = os.path.join(self.temp_dir, 'nonexistent.txt')
        db = SignatureDatabase(nonexistent_file)
        
        assert db.get_signature_count() == 0
    
    def test_add_signature(self):
        """Test l'ajout de nouvelles signatures."""
        db = SignatureDatabase(self.signatures_file)
        initial_count = db.get_signature_count()
        
        # Ajouter une nouvelle signature
        success = db.add_signature("abcdef1234567890abcdef1234567890", "Test.Malware", save_to_file=False)
        assert success is True
        assert db.get_signature_count() == initial_count + 1
        assert db.check_signature("abcdef1234567890abcdef1234567890") == "Test.Malware"
    
    def test_add_invalid_signature(self):
        """Test l'ajout d'une signature invalide."""
        db = SignatureDatabase(self.signatures_file)
        
        # Hash trop court
        assert db.add_signature("short", "Test.Malware", save_to_file=False) is False
        
        # Hash avec caractères invalides
        assert db.add_signature("gggggggggggggggggggggggggggggggg", "Test.Malware", save_to_file=False) is False


class TestAntivirusScanner:
    """Tests pour la classe AntivirusScanner."""
    
    def setup_method(self):
        """Setup avant chaque test."""
        self.temp_dir = tempfile.mkdtemp()
        self.signatures_file = os.path.join(self.temp_dir, 'test_signatures.txt')
        self.quarantine_dir = os.path.join(self.temp_dir, 'quarantine')
        
        # Configuration de test
        self.config = {
            'antivirus': {
                'signatures_file': self.signatures_file,
                'quarantine_dir': self.quarantine_dir,
                'scan_chunk_size': 4096,
                'max_file_size': 10 * 1024 * 1024  # 10MB
            },
            'logging': {
                'level': 'INFO'
            },
            'general': {
                'enable_heuristics': False
            }
        }
        
        # Créer fichier de signatures avec EICAR
        with open(self.signatures_file, 'w', encoding='utf-8') as f:
            f.write(f"{EICAR_MD5_HASH}:EICAR-TEST-FILE\n")
        
        # Créer des fichiers de test
        self.test_files_dir = os.path.join(self.temp_dir, 'test_files')
        os.makedirs(self.test_files_dir)
        
        # Fichier normal
        self.normal_file = os.path.join(self.test_files_dir, 'normal.txt')
        with open(self.normal_file, 'w', encoding='utf-8') as f:
            f.write("Ceci est un fichier normal.")
        
        # Fichier EICAR
        self.eicar_file = os.path.join(self.test_files_dir, 'eicar.txt')
        with open(self.eicar_file, 'w', encoding='ascii') as f:
            f.write(EICAR_TEST_STRING)
    
    def teardown_method(self):
        """Cleanup après chaque test."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_scanner_initialization(self):
        """Test l'initialisation du scanner."""
        scanner = AntivirusScanner(self.config)
        
        assert scanner.signature_db.get_signature_count() == 1
        assert scanner.quarantine_dir == self.quarantine_dir
        assert scanner.chunk_size == 4096
    
    def test_scan_normal_file(self):
        """Test le scan d'un fichier normal (non infecté)."""
        scanner = AntivirusScanner(self.config)
        result = scanner.scan_file(self.normal_file)
        
        assert isinstance(result, ScanResult)
        assert result.file_path == self.normal_file
        assert result.is_infected is False
        assert result.signature_matched is None
        assert result.error_message is None
        assert len(result.file_hash) == 32  # MD5 hash
    
    def test_scan_eicar_file(self):
        """Test le scan du fichier EICAR (infecté)."""
        scanner = AntivirusScanner(self.config)
        result = scanner.scan_file(self.eicar_file)
        
        assert result.is_infected is True
        assert result.signature_matched == "EICAR-TEST-FILE"
        assert result.file_hash == EICAR_MD5_HASH
        assert result.error_message is None
    
    def test_scan_nonexistent_file(self):
        """Test le scan d'un fichier qui n'existe pas."""
        scanner = AntivirusScanner(self.config)
        nonexistent_file = os.path.join(self.temp_dir, 'nonexistent.txt')
        result = scanner.scan_file(nonexistent_file)
        
        assert result.is_infected is False
        assert result.error_message is not None
    
    def test_quarantine_file(self):
        """Test la mise en quarantaine d'un fichier."""
        scanner = AntivirusScanner(self.config)
        
        # Créer un fichier à mettre en quarantaine
        test_file = os.path.join(self.temp_dir, 'to_quarantine.txt')
        with open(test_file, 'w') as f:
            f.write("Fichier à mettre en quarantaine")
        
        # Vérifier que le fichier existe avant
        assert os.path.exists(test_file)
        
        # Mettre en quarantaine
        success = scanner.quarantine_file(test_file)
        
        assert success is True
        assert not os.path.exists(test_file)  # Fichier déplacé
        
        # Vérifier que le fichier est dans la quarantaine
        quarantine_files = list(Path(self.quarantine_dir).glob('*'))
        assert len(quarantine_files) == 1
    
    def test_scan_directory(self):
        """Test le scan d'un répertoire complet."""
        scanner = AntivirusScanner(self.config)
        
        # Scanner le répertoire de test
        results = scanner.scan_directory(self.test_files_dir, auto_quarantine=False)
        
        assert 'summary' in results
        summary = results['summary']
        
        assert summary['files_scanned'] == 2  # normal.txt + eicar.txt
        assert summary['files_infected'] == 1  # eicar.txt
        assert summary['files_clean'] >= 1    # normal.txt
        
        # Vérifier qu'il y a bien un fichier infecté dans les résultats
        infected_files = results['infected_files']
        assert len(infected_files) == 1
        assert infected_files[0]['malware_name'] == 'EICAR-TEST-FILE'
    
    def test_create_eicar_test_file(self):
        """Test la création du fichier EICAR."""
        scanner = AntivirusScanner(self.config)
        
        eicar_path = os.path.join(self.temp_dir, 'created_eicar.txt')
        success = scanner.create_eicar_test_file(eicar_path)
        
        assert success is True
        assert os.path.exists(eicar_path)
        
        # Vérifier le contenu
        with open(eicar_path, 'r', encoding='ascii') as f:
            content = f.read()
            assert content == EICAR_TEST_STRING
        
        # Vérifier que le MD5 correspond
        calculated_hash = calculate_md5_hash(eicar_path)
        assert calculated_hash == EICAR_MD5_HASH


class TestUtils:
    """Tests pour les fonctions utilitaires."""
    
    def setup_method(self):
        """Setup avant chaque test."""
        self.temp_dir = tempfile.mkdtemp()
    
    def teardown_method(self):
        """Cleanup après chaque test."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_calculate_md5_hash(self):
        """Test le calcul MD5 d'un fichier."""
        test_file = os.path.join(self.temp_dir, 'test.txt')
        test_content = "Hello, World!"
        
        with open(test_file, 'w', encoding='utf-8') as f:
            f.write(test_content)
        
        # MD5 de "Hello, World!" devrait être connu
        expected_hash = "65a8e27d8879283831b664bd8b7f0ad4"
        calculated_hash = calculate_md5_hash(test_file)
        
        assert calculated_hash == expected_hash
    
    def test_calculate_md5_nonexistent_file(self):
        """Test MD5 d'un fichier qui n'existe pas."""
        nonexistent_file = os.path.join(self.temp_dir, 'nonexistent.txt')
        result = calculate_md5_hash(nonexistent_file)
        
        assert result is None
    
    def test_eicar_constants(self):
        """Test que les constantes EICAR sont correctes."""
        # Vérifier que le hash MD5 du string EICAR est correct
        temp_file = os.path.join(self.temp_dir, 'eicar_test.txt')
        with open(temp_file, 'w', encoding='ascii') as f:
            f.write(EICAR_TEST_STRING)
        
        calculated_hash = calculate_md5_hash(temp_file)
        assert calculated_hash == EICAR_MD5_HASH


@pytest.mark.integration
class TestIntegration:
    """Tests d'intégration complets."""
    
    def setup_method(self):
        """Setup avant chaque test."""
        self.temp_dir = tempfile.mkdtemp()
        self.project_dir = os.path.join(self.temp_dir, 'project')
        os.makedirs(self.project_dir)
        
        # Créer une structure complète de test
        self.setup_test_environment()
    
    def teardown_method(self):
        """Cleanup après chaque test."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def setup_test_environment(self):
        """Crée un environnement de test complet."""
        # Fichier de signatures
        signatures_file = os.path.join(self.project_dir, 'signatures.txt')
        with open(signatures_file, 'w') as f:
            f.write(f"{EICAR_MD5_HASH}:EICAR-TEST-FILE\n")
            f.write("5d41402abc4b2a76b9719d911017c592:Demo.Trojan\n")
        
        # Répertoire de test avec plusieurs fichiers
        test_dir = os.path.join(self.project_dir, 'scan_test')
        os.makedirs(test_dir)
        
        # Fichier normal
        with open(os.path.join(test_dir, 'normal.txt'), 'w') as f:
            f.write("Fichier normal")
        
        # Fichier EICAR
        with open(os.path.join(test_dir, 'eicar.txt'), 'w', encoding='ascii') as f:
            f.write(EICAR_TEST_STRING)
        
        # Sous-répertoire avec fichier
        sub_dir = os.path.join(test_dir, 'subdir')
        os.makedirs(sub_dir)
        with open(os.path.join(sub_dir, 'another.txt'), 'w') as f:
            f.write("Autre fichier normal")
        
        self.signatures_file = signatures_file
        self.test_dir = test_dir
    
    def test_complete_scan_workflow(self):
        """Test complet: scan + quarantaine + rapport."""
        config = {
            'antivirus': {
                'signatures_file': self.signatures_file,
                'quarantine_dir': os.path.join(self.project_dir, 'quarantine'),
                'scan_chunk_size': 4096
            },
            'logging': {'level': 'INFO'},
            'general': {'enable_heuristics': False}
        }
        
        scanner = AntivirusScanner(config)
        
        # Scanner avec mise en quarantaine automatique
        results = scanner.scan_directory(self.test_dir, auto_quarantine=True)
        
        # Vérifications
        summary = results['summary']
        assert summary['files_scanned'] == 3
        assert summary['files_infected'] == 1
        assert summary['files_quarantined'] == 1
        
        # Vérifier que le fichier EICAR est en quarantaine
        quarantine_dir = config['antivirus']['quarantine_dir']
        quarantine_files = list(Path(quarantine_dir).glob('*'))
        assert len(quarantine_files) == 1
        
        # Vérifier que le fichier original n'existe plus
        eicar_path = os.path.join(self.test_dir, 'eicar.txt')
        assert not os.path.exists(eicar_path)


if __name__ == '__main__':
    # Lancer les tests si exécuté directement
    pytest.main([__file__, '-v'])