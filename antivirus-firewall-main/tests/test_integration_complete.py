import os
import tempfile
import pytest
import json
import time
import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.main import CyberSecurityCLI
from src.antivirus import AntivirusScanner
from src.firewall import FirewallMonitor
from src.utils import EICAR_TEST_STRING


class TestCLIIntegration:
    """Tests d'intégration pour l'interface CLI complète"""

    @pytest.fixture
    def temp_workspace(self):
        """Espace de travail temporaire complet"""
        temp_dir = tempfile.mkdtemp(prefix="cli_integration_")
        
        # Créer structure de répertoires
        for subdir in ['logs', 'data', 'quarantine', 'test_files']:
            os.makedirs(os.path.join(temp_dir, subdir), exist_ok=True)
        
        yield temp_dir
        
        # Cleanup
        shutil.rmtree(temp_dir, ignore_errors=True)

    @pytest.fixture
    def full_config(self, temp_workspace):
        """Configuration complète pour tests d'intégration"""
        config = {
            'antivirus': {
                'signatures_file': os.path.join(temp_workspace, 'data', 'signatures.txt'),
                'quarantine_dir': os.path.join(temp_workspace, 'quarantine'),
                'scan_chunk_size': 4096,
                'max_workers': 2,
                'log_file': os.path.join(temp_workspace, 'logs', 'antivirus.log')
            },
            'firewall': {
                'blocklist_file': os.path.join(temp_workspace, 'data', 'blocklist.json'),
                'log_file': os.path.join(temp_workspace, 'logs', 'firewall.log'),
                'enable_raw_socket': False,
                'monitor_interval': 0.1
            },
            'logging': {
                'level': 'INFO',
                'console_colors': True,
                'log_file': os.path.join(temp_workspace, 'logs', 'main.log')
            },
            'general': {
                'project_name': 'CyberSec Test Suite',
                'version': '1.0.0-test',
                'enable_heuristics': True
            }
        }
        
        # Créer fichiers de configuration nécessaires
        config_file = os.path.join(temp_workspace, 'config.json')
        with open(config_file, 'w') as f:
            json.dump(config, f, indent=2)
        
        # Créer fichier de signatures avec EICAR
        with open(config['antivirus']['signatures_file'], 'w') as f:
            f.write("# Test signatures for integration tests\n")
            f.write(f"44d88612fea8a8f36de82e1278abb02f:EICAR-Test-File\n")
        
        # Créer fichier blocklist initial
        initial_blocklist = {
            "192.168.1.100": {"reason": "Integration test", "added_at": "2024-01-01T12:00:00"}
        }
        with open(config['firewall']['blocklist_file'], 'w') as f:
            json.dump(initial_blocklist, f, indent=2)
        
        return config_file

    @pytest.fixture
    def cli_instance(self, full_config):
        """Instance CLI configurée pour les tests"""
        return CyberSecurityCLI(full_config, quiet=True)  # Mode quiet pour tests

    # ===== TESTS D'INTÉGRATION SCAN =====

    def test_cli_scan_integration(self, cli_instance, temp_workspace):
        """Test intégration complète du scan CLI"""
        # Créer fichiers de test variés
        test_files = [
            ('clean.txt', 'Contenu propre et sain'),
            ('document.pdf', 'Faux contenu PDF pour test'),
            ('malware.exe', EICAR_TEST_STRING),  # Fichier infecté
            ('data.json', '{"test": "data", "safe": true}')
        ]
        
        test_dir = os.path.join(temp_workspace, 'scan_test')
        os.makedirs(test_dir, exist_ok=True)
        
        for filename, content in test_files:
            filepath = os.path.join(test_dir, filename)
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(content)
        
        # Exécuter scan via CLI
        cli_instance.scan_command(test_dir, auto_quarantine=True, verbose=False)
        
        # Vérifier résultats
        quarantine_files = list(Path(cli_instance.antivirus.quarantine_dir).glob('*'))
        assert len(quarantine_files) == 1  # Fichier EICAR en quarantaine
        
        # Vérifier que fichier infecté n'est plus dans répertoire original
        original_malware = os.path.join(test_dir, 'malware.exe')
        assert not os.path.exists(original_malware)
        
        print("✅ Integration scan CLI réussie")

    def test_cli_status_command(self, cli_instance):
        """Test commande status avec état système complet"""
        # Simuler une activité système
        cli_instance.firewall.add_ip_to_blocklist("203.0.113.10", "Test status")
        
        # Capturer sortie status (ici on vérifie juste pas d'exception)
        try:
            cli_instance._print_status()
            success = True
        except Exception as e:
            success = False
            print(f"Erreur status: {e}")
        
        assert success == True
        
        # Vérifier données status
        stats = cli_instance.firewall.get_statistics()
        assert stats['blocklist_size'] >= 1  # Au moins IP de test
        
        av_count = cli_instance.antivirus.signature_db.get_signature_count()
        assert av_count >= 1  # Au moins signature EICAR
        
        print("✅ Commande status intégrée")

    def test_cli_firewall_integration(self, cli_instance):
        """Test intégration commandes firewall"""
        # Test ajout IP via CLI
        test_ip = "198.51.100.42"
        cli_instance.add_ip_command(test_ip, "Test CLI integration")
        
        # Vérifier ajout
        assert cli_instance.firewall.is_ip_blocked(test_ip) == True
        
        # Test suppression IP via CLI
        cli_instance.remove_ip_command(test_ip)
        
        # Vérifier suppression
        assert cli_instance.firewall.is_ip_blocked(test_ip) == False
        
        print("✅ Intégration firewall CLI réussie")

    def test_cli_test_command_integration(self, cli_instance, temp_workspace):
        """Test commande test (création et scan EICAR)"""
        test_files_dir = os.path.join(temp_workspace, 'test_files')
        os.makedirs(test_files_dir, exist_ok=True)
        
        # Simuler la commande test
        eicar_file = os.path.join(test_files_dir, 'eicar.txt')
        
        # Créer fichier EICAR manuellement (simulation CLI)
        success = cli_instance.antivirus.create_eicar_test_file(eicar_file)
        assert success == True
        assert os.path.exists(eicar_file)
        
        # Scanner le fichier créé
        cli_instance.scan_command(test_files_dir, auto_quarantine=True, verbose=False)
        
        # Vérifier détection et quarantaine
        assert not os.path.exists(eicar_file)  # Fichier mis en quarantaine
        
        quarantine_files = list(Path(cli_instance.antivirus.quarantine_dir).glob('*'))
        assert len(quarantine_files) >= 1
        
        print("✅ Commande test intégrée")

    def test_cli_logs_command(self, cli_instance, temp_workspace):
        """Test commande logs avec fichiers de log réels"""
        # Générer activité pour créer logs
        test_ip = "10.0.0.123"
        cli_instance.add_ip_command(test_ip, "Génération logs test")
        
        # Créer fichier test et scanner
        test_file = os.path.join(temp_workspace, 'log_test.txt')
        with open(test_file, 'w') as f:
            f.write("Contenu test pour logs")
        
        cli_instance.scan_command(temp_workspace, auto_quarantine=False, verbose=False)
        
        # Tester commande logs (vérification pas d'exception)
        try:
            cli_instance.logs_command(lines=10, log_type='both')
            logs_success = True
        except Exception as e:
            logs_success = False
            print(f"Erreur logs: {e}")
        
        assert logs_success == True
        
        # Vérifier existence des fichiers de log
        antivirus_log = cli_instance.config['antivirus']['log_file']
        firewall_log = cli_instance.config['firewall']['log_file']
        
        assert os.path.exists(antivirus_log)
        assert os.path.exists(firewall_log)
        
        print("✅ Commande logs intégrée")

    # ===== TESTS PERFORMANCE INTÉGRÉE =====

    @pytest.mark.slow
    def test_cli_performance_integration(self, cli_instance, temp_workspace):
        """Test performance intégration CLI complète"""
        print("🚀 Test performance intégration - 500 fichiers + monitoring")
        
        # Créer 500 fichiers de test
        perf_dir = os.path.join(temp_workspace, 'performance_test')
        os.makedirs(perf_dir, exist_ok=True)
        
        start_setup = time.time()
        
        # Créer fichiers variés
        for i in range(495):
            content = f"Fichier test {i:04d}\n" + ("X" * (i % 200))
            filepath = os.path.join(perf_dir, f'subfolder_{i//50}', f'file_{i:04d}.txt')
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            with open(filepath, 'w') as f:
                f.write(content)
        
        # Ajouter 5 fichiers EICAR
        for j in range(5):
            eicar_path = os.path.join(perf_dir, f'malware_{j}.com')
            with open(eicar_path, 'w') as f:
                f.write(EICAR_TEST_STRING)
        
        setup_duration = time.time() - start_setup
        print(f"📁 Setup: {setup_duration:.1f}s pour 500 fichiers")
        
        # Test performance scan intégré
        start_scan = time.time()
        cli_instance.scan_command(perf_dir, auto_quarantine=True, verbose=False)
        scan_duration = time.time() - start_scan
        
        # Vérifications performance
        assert scan_duration < 20.0, f"Scan trop lent: {scan_duration:.1f}s"
        
        files_per_sec = 500 / scan_duration
        print(f"⚡ Performance: {files_per_sec:.1f} fichiers/s")
        
        # Vérifier résultats
        quarantine_files = list(Path(cli_instance.antivirus.quarantine_dir).glob('*'))
        assert len(quarantine_files) == 5, f"Attendu 5 fichiers en quarantaine, trouvé {len(quarantine_files)}"
        
        print(f"✅ Performance intégration: 500 fichiers en {scan_duration:.1f}s")

    # ===== TESTS GESTION D'ERREURS INTÉGRÉES =====

    def test_cli_error_handling_integration(self, cli_instance):
        """Test gestion d'erreurs dans contexte CLI intégré"""
        # Test scan répertoire inexistant
        nonexistent_dir = "/path/that/does/not/exist/anywhere"
        
        try:
            cli_instance.scan_command(nonexistent_dir, auto_quarantine=False, verbose=False)
            scan_error_handled = True
        except Exception:
            scan_error_handled = False
        
        assert scan_error_handled == True  # Ne doit pas lever d'exception
        
        # Test ajout IP invalide
        cli_instance.add_ip_command("999.999.999.999", "Test erreur")
        
        # Test suppression IP inexistante
        cli_instance.remove_ip_command("1.2.3.4")
        
        print("✅ Gestion erreurs intégrée")

    def test_cli_concurrent_operations(self, cli_instance, temp_workspace):
        """Test opérations CLI concurrentes"""
        import threading
        import queue
        
        results = queue.Queue()
        
        def scan_operation():
            try:
                test_dir = os.path.join(temp_workspace, 'concurrent_scan')
                os.makedirs(test_dir, exist_ok=True)
                
                # Créer fichiers de test
                for i in range(10):
                    with open(os.path.join(test_dir, f'file_{i}.txt'), 'w') as f:
                        f.write(f"Test content {i}")
                
                cli_instance.scan_command(test_dir, auto_quarantine=False, verbose=False)
                results.put(("scan", True))
            except Exception as e:
                results.put(("scan", False, str(e)))
        
        def firewall_operation():
            try:
                for i in range(5):
                    cli_instance.add_ip_command(f"10.0.1.{i}", f"Concurrent test {i}")
                    time.sleep(0.01)
                results.put(("firewall", True))
            except Exception as e:
                results.put(("firewall", False, str(e)))
        
        # Lancer opérations concurrentes
        scan_thread = threading.Thread(target=scan_operation)
        firewall_thread = threading.Thread(target=firewall_operation)
        
        scan_thread.start()
        firewall_thread.start()
        
        scan_thread.join()
        firewall_thread.join()
        
        # Vérifier résultats
        scan_result = results.get()
        firewall_result = results.get()
        
        assert scan_result[1] == True, f"Scan concurrent échoué: {scan_result}"
        assert firewall_result[1] == True, f"Firewall concurrent échoué: {firewall_result}"
        
        print("✅ Opérations concurrentes réussies")

    # ===== TESTS CONFIGURATION INTÉGRÉE =====

    def test_cli_configuration_modes(self, temp_workspace):
        """Test différents modes de configuration CLI"""
        config_file = os.path.join(temp_workspace, 'config_test.json')
        
        # Configuration de base
        config = {
            'antivirus': {
                'signatures_file': os.path.join(temp_workspace, 'sigs.txt'),
                'quarantine_dir': os.path.join(temp_workspace, 'q'),
                'scan_chunk_size': 2048
            },
            'firewall': {
                'blocklist_file': os.path.join(temp_workspace, 'bl.json'),
                'log_file': os.path.join(temp_workspace, 'fw.log'),
                'enable_raw_socket': False
            },
            'logging': {'level': 'DEBUG'}
        }
        
        with open(config_file, 'w') as f:
            json.dump(config, f)
        
        # Créer fichiers nécessaires
        with open(config['antivirus']['signatures_file'], 'w') as f:
            f.write("44d88612fea8a8f36de82e1278abb02f:EICAR-Test\n")
        
        with open(config['firewall']['blocklist_file'], 'w') as f:
            json.dump({}, f)
        
        # Test mode normal
        cli_normal = CyberSecurityCLI(config_file, verbose=False, quiet=False)
        assert cli_normal.verbose == False
        assert cli_normal.quiet == False
        
        # Test mode verbose
        cli_verbose = CyberSecurityCLI(config_file, verbose=True, quiet=False)
        assert cli_verbose.verbose == True
        
        # Test mode quiet
        cli_quiet = CyberSecurityCLI(config_file, verbose=False, quiet=True)
        assert cli_quiet.quiet == True
        
        print("✅ Modes configuration testés")

    def test_cli_persistence_integration(self, cli_instance, temp_workspace):
        """Test persistance des données entre opérations CLI"""
        # Ajouter IP à blocklist
        test_ip = "172.16.0.100"
        cli_instance.add_ip_command(test_ip, "Test persistance")
        
        # Créer et mettre fichier en quarantaine
        malware_file = os.path.join(temp_workspace, 'persistent_malware.txt')
        with open(malware_file, 'w') as f:
            f.write(EICAR_TEST_STRING)
        
        cli_instance.scan_command(temp_workspace, auto_quarantine=True, verbose=False)
        
        # Redémarrer CLI (nouvelle instance)
        new_cli = CyberSecurityCLI(cli_instance.config_file, quiet=True)
        
        # Vérifier persistance IP
        assert new_cli.firewall.is_ip_blocked(test_ip) == True
        
        # Vérifier persistance quarantaine
        quarantine_files = list(Path(new_cli.antivirus.quarantine_dir).glob('*'))
        assert len(quarantine_files) >= 1
        
        # Vérifier signature database
        assert new_cli.antivirus.signature_db.get_signature_count() >= 1
        
        print("✅ Persistance données validée")


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v", "--tb=short"])