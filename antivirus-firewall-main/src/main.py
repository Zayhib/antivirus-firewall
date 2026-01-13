"""
Interface CLI principale pour le système Antivirus + Firewall
Point d'entrée unifier pour toutes les fonctionnalités du projet

Cette interface CLI permet d'utiliser facilement toutes les fonctionnalités
du projet de cybersécurité via des commandes simples et intuitives.

Commandes supportées:
- scan [repertoire] : Scanner un répertoire pour détecter les malwares
- monitor : Démarrer le monitoring firewall
- add-ip [ip] : Ajouter une IP à la blocklist
- remove-ip [ip] : Retirer une IP de la blocklist
- status : Afficher le statut du système
- logs : Afficher les logs récents
- test : Créer et tester avec le fichier EICAR
- config : Afficher/modifier la configuration

L'interface utilise argparse pour une gestion robuste des arguments
et colorama pour un affichage coloré dans le terminal.
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional

# Imports locaux du projet
from .logger import init_logging, get_logger
from .antivirus import AntivirusScanner
from .firewall import FirewallMonitor
from .utils import load_json_file, format_file_size, is_valid_ip
from .analytics import SecurityAnalytics

# Import conditionnel de colorama pour affichage coloré
try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    # Classes vides pour éviter les erreurs
    class _DummyColor:
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = ""
        BRIGHT = ""
        RESET_ALL = ""
    Fore = Back = Style = _DummyColor()


class CyberSecurityCLI:
    """
    Interface CLI principale pour le système de cybersécurité.
    
    Cette classe encapsule toutes les commandes disponibles et
    gère l'interaction avec l'utilisateur de manière conviviale.
    """
    
    def __init__(self, config_file: str = 'config.json', verbose: bool = False, quiet: bool = False):
        """
        Initialise l'interface CLI.
        
        Args:
            config_file: Chemin vers le fichier de configuration
            verbose: Active le mode verbose (-v)
            quiet: Active le mode silencieux (-q)
        """
        self.config_file = config_file
        self.verbose = verbose
        self.quiet = quiet
        self.config = self._load_configuration()
        
        # Ajuster le niveau de logging selon les modes
        if self.quiet:
            self.config['logging'] = self.config.get('logging', {})
            self.config['logging']['level'] = 'ERROR'
        elif self.verbose:
            self.config['logging'] = self.config.get('logging', {})
            self.config['logging']['level'] = 'DEBUG'
        
        # Initialiser le système de logging
        self.security_logger = init_logging(self.config)
        self.logger = get_logger('cli', self.config.get('logging', {}).get('log_file'))
        
        # Initialiser les modules
        self.antivirus = AntivirusScanner(self.config)
        self.firewall = FirewallMonitor(self.config)
        self.analytics = SecurityAnalytics(self.config)
        
        # Charger l'historique d'analyse
        self.analytics._load_analytics_data()
        
        # État de l'application
        self.monitoring_active = False
        
        if not self.quiet:
            self.logger.info(f"Interface CLI initialisée (verbose={self.verbose}, quiet={self.quiet})")
    
    def _load_configuration(self) -> Dict[str, Any]:
        """
        Charge la configuration depuis le fichier JSON.
        
        Returns:
            dict: Configuration chargée ou configuration par défaut
        """
        default_config = {
            'antivirus': {
                'signatures_file': 'data/signatures.txt',
                'quarantine_dir': 'quarantine',
                'scan_chunk_size': 4096,
                'log_file': 'logs/antivirus.log'
            },
            'firewall': {
                'blocklist_file': 'data/blocklist.json',
                'log_file': 'logs/firewall.log',
                'enable_raw_socket': False
            },
            'logging': {
                'level': 'INFO',
                'console_colors': True
            },
            'general': {
                'project_name': 'CyberSec Antivirus + Firewall',
                'version': '1.0.0'
            }
        }
        
        config = load_json_file(self.config_file, default_config)
        
        # Créer les répertoires nécessaires
        for path in ['logs', 'data', 'quarantine']:
            os.makedirs(path, exist_ok=True)
        
        return config
    
    def _print_info(self, message: str, level: str = "INFO") -> None:
        """
        Affiche un message selon le mode d'affichage
        
        Args:
            message: Message à afficher
            level: Niveau du message (DEBUG, INFO, WARNING, ERROR)
        """
        # Mode silencieux : afficher seulement les erreurs
        if self.quiet and level not in ['ERROR', 'CRITICAL']:
            return
        
        # Mode verbose : afficher tout avec plus de détails
        if self.verbose:
            timestamp = datetime.now().strftime('%H:%M:%S')
            if COLORAMA_AVAILABLE:
                level_colors = {
                    'DEBUG': Fore.CYAN,
                    'INFO': Fore.GREEN,
                    'WARNING': Fore.YELLOW,
                    'ERROR': Fore.RED,
                    'CRITICAL': Fore.MAGENTA
                }
                color = level_colors.get(level, Fore.WHITE)
                print(f"[{timestamp}] {color}[{level}]{Style.RESET_ALL} {message}")
            else:
                print(f"[{timestamp}] [{level}] {message}")
        else:
            # Mode normal : affichage simple
            print(message)
    
    def _print_verbose(self, message: str) -> None:
        """Affiche un message seulement en mode verbose"""
        if self.verbose:
            self._print_info(message, "DEBUG")
    
    def _print_error(self, message: str) -> None:
        """Affiche un message d'erreur (toujours affiché sauf si quiet)"""
        if not self.quiet:
            self._print_info(message, "ERROR")
    
    def _print_warning(self, message: str) -> None:
        """Affiche un avertissement (affiché sauf en mode quiet)"""
        if not self.quiet:
            self._print_info(message, "WARNING")
    
    def _print_success(self, message: str) -> None:
        """Affiche un message de succès avec formatage"""
        if not self.quiet:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.GREEN}✅ {message}{Style.RESET_ALL}")
            else:
                print(f"✅ {message}")
    
    def _print_banner(self) -> None:
        """Affiche la bannière du programme (seulement si pas en mode quiet)."""
        if self.quiet:
            return
            
        if COLORAMA_AVAILABLE:
            print(f"{Fore.CYAN}{Style.BRIGHT}")
        
        banner = """
╔══════════════════════════════════════════════════════════════╗
║                    CYBERSEC ANTIVIRUS + FIREWALL             ║
║                     Projet Académique 3GLD                   ║
║                  Sécurité des Systèmes - 2024                ║
╚══════════════════════════════════════════════════════════════╝
"""
        print(banner)
        
        project_info = self.config.get('general', {})
        version = project_info.get('version', '1.0.0')
        
        if COLORAMA_AVAILABLE:
            print(f"{Fore.GREEN}Version: {version}")
            if self.verbose:
                print(f"{Fore.CYAN}Mode verbose activé - Affichage détaillé")
            print(f"{Fore.YELLOW}Type 'python -m src.main --help' pour voir les commandes disponibles{Style.RESET_ALL}")
        else:
            print(f"Version: {version}")
            if self.verbose:
                print("Mode verbose activé - Affichage détaillé")
            print("Type 'python -m src.main --help' pour voir les commandes disponibles")
        
        print()
    
    def _print_status(self) -> None:
        """Affiche le statut actuel du système."""
        if COLORAMA_AVAILABLE:
            print(f"{Fore.BLUE}{Style.BRIGHT}=== STATUT DU SYSTÈME ==={Style.RESET_ALL}")
        else:
            print("=== STATUT DU SYSTÈME ===")
        
        # Statut antivirus
        signatures_count = self.antivirus.signature_db.get_signature_count()
        color = Fore.GREEN if signatures_count > 0 else Fore.RED
        
        if COLORAMA_AVAILABLE:
            print(f"🛡️  Antivirus: {color}{signatures_count} signatures chargées{Style.RESET_ALL}")
        else:
            print(f"Antivirus: {signatures_count} signatures chargées")
        
        # Statut firewall
        firewall_stats = self.firewall.get_statistics()
        status = firewall_stats['monitoring_status']
        color = Fore.GREEN if status == 'active' else Fore.YELLOW
        
        if COLORAMA_AVAILABLE:
            print(f"🔥 Firewall: {color}{status.capitalize()}{Style.RESET_ALL}")
        else:
            print(f"Firewall: {status.capitalize()}")
        
        if status == 'active':
            uptime = firewall_stats.get('uptime_seconds', 0)
            connections = firewall_stats.get('connections_monitored', 0)
            blocked = firewall_stats.get('connections_blocked', 0)
            
            print(f"   ⏱️  Uptime: {uptime:.1f}s")
            print(f"   📊 Connexions: {connections} (bloquées: {blocked})")
        
        # Statut des répertoires
        quarantine_files = len(list(Path(self.config['antivirus']['quarantine_dir']).glob('*'))) if os.path.exists(self.config['antivirus']['quarantine_dir']) else 0
        
        if COLORAMA_AVAILABLE:
            color = Fore.RED if quarantine_files > 0 else Fore.GREEN
            print(f"🗂️  Quarantaine: {color}{quarantine_files} fichiers{Style.RESET_ALL}")
        else:
            print(f"Quarantaine: {quarantine_files} fichiers")
        
        print()
    
    def scan_command(self, directory: str, auto_quarantine: bool = True, 
                    verbose: bool = False) -> None:
        """
        Exécute une commande de scan antivirus.
        
        Args:
            directory: Répertoire à scanner
            auto_quarantine: Mettre en quarantaine automatiquement
            verbose: Affichage détaillé
        """
        if not os.path.exists(directory):
            if COLORAMA_AVAILABLE:
                print(f"{Fore.RED}Erreur: Le répertoire '{directory}' n'existe pas{Style.RESET_ALL}")
            else:
                print(f"Erreur: Le répertoire '{directory}' n'existe pas")
            return
        
        if COLORAMA_AVAILABLE:
            print(f"{Fore.BLUE}🔍 Démarrage du scan: {directory}{Style.RESET_ALL}")
        else:
            print(f"Démarrage du scan: {directory}")
        
        # Callback pour afficher la progression
        def progress_callback(current: int, total: int):
            if verbose:
                progress = (current / total) * 100
                print(f"Progression: {current}/{total} fichiers ({progress:.1f}%)", end='\r')
        
        if verbose:
            self.antivirus.set_progress_callback(progress_callback)
        
        # Exécuter le scan
        start_time = time.time()
        results = self.antivirus.scan_directory(directory, auto_quarantine)
        scan_duration = time.time() - start_time
        
        # Ajouter la durée aux résultats
        results['summary']['scan_duration'] = scan_duration
        
        # Collecter les données pour analyse
        self.analytics.collect_scan_data(results)
        
        # Afficher les résultats
        self._display_scan_results(results, scan_duration)
    
    def _display_scan_results(self, results: Dict[str, Any], scan_duration: float) -> None:
        """
        Affiche les résultats d'un scan de manière formatée.
        
        Args:
            results: Résultats du scan
            scan_duration: Durée du scan en secondes
        """
        summary = results['summary']
        
        if COLORAMA_AVAILABLE:
            print(f"\n{Fore.GREEN}{Style.BRIGHT}=== RÉSULTATS DU SCAN ==={Style.RESET_ALL}")
        else:
            print("\n=== RÉSULTATS DU SCAN ===")
        
        # Résumé général
        print(f"⏱️  Durée: {scan_duration:.2f} secondes")
        print(f"📁 Fichiers scannés: {summary['files_scanned']}")
        print(f"📊 Taille totale: {format_file_size(summary['total_size_scanned'])}")
        print(f"⚡ Performance: {summary['files_scanned']/scan_duration:.1f} fichiers/sec")
        print()
        
        # Résultats de sécurité
        infected_count = summary['files_infected']
        suspicious_count = summary['files_suspicious']
        
        if infected_count > 0:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.RED}🦠 FICHIERS INFECTÉS: {infected_count}{Style.RESET_ALL}")
            else:
                print(f"FICHIERS INFECTÉS: {infected_count}")
            
            for infected in results['infected_files'][:5]:  # Afficher max 5
                print(f"   ⚠️  {infected['path']}")
                print(f"      Malware: {infected['malware_name']}")
                print(f"      Hash: {infected['hash']}")
                print()
            
            if len(results['infected_files']) > 5:
                print(f"   ... et {len(results['infected_files']) - 5} autres fichiers infectés")
        
        if suspicious_count > 0:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.YELLOW}⚠️  FICHIERS SUSPECTS (heuristique): {suspicious_count}{Style.RESET_ALL}")
            else:
                print(f"FICHIERS SUSPECTS (heuristique): {suspicious_count}")
            
            for suspicious in results['suspicious_files'][:3]:
                print(f"   🔍 {suspicious['path']}")
                print(f"      Raisons: {', '.join(suspicious['reasons'])}")
        
        # Erreurs
        if results['errors']:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.YELLOW}❌ Erreurs: {len(results['errors'])}{Style.RESET_ALL}")
            else:
                print(f"Erreurs: {len(results['errors'])}")
        
        # Message final
        if infected_count == 0 and suspicious_count == 0:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.GREEN}✅ Aucune menace détectée !{Style.RESET_ALL}")
            else:
                print("✅ Aucune menace détectée !")
        else:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.RED}⚠️  {infected_count} menaces détectées et mises en quarantaine{Style.RESET_ALL}")
            else:
                print(f"⚠️ {infected_count} menaces détectées et mises en quarantaine")
    
    def monitor_command(self, duration: Optional[int] = None) -> None:
        """
        Démarre le monitoring firewall.
        
        Args:
            duration: Durée en secondes (None = infini)
        """
        if self.monitoring_active:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.YELLOW}Le monitoring est déjà actif{Style.RESET_ALL}")
            else:
                print("Le monitoring est déjà actif")
            return
        
        if COLORAMA_AVAILABLE:
            print(f"{Fore.BLUE}🔥 Démarrage du monitoring firewall...{Style.RESET_ALL}")
        else:
            print("Démarrage du monitoring firewall...")
        
        # Callback pour afficher les événements en temps réel
        def connection_callback(connection):
            timestamp = connection.timestamp.strftime('%H:%M:%S')
            status = "BLOQUÉE" if connection.is_blocked else "autorisée"
            color = Fore.RED if connection.is_blocked else Fore.GREEN
            
            if COLORAMA_AVAILABLE:
                print(f"{timestamp} | {color}{status:>10}{Style.RESET_ALL} | "
                      f"{connection.source_ip:>15} -> "
                      f"{connection.destination_ip:>15}:{connection.destination_port} "
                      f"({connection.protocol})")
            else:
                print(f"{timestamp} | {status:>10} | "
                      f"{connection.source_ip:>15} -> "
                      f"{connection.destination_ip:>15}:{connection.destination_port} "
                      f"({connection.protocol})")
        
        self.firewall.set_event_callback(connection_callback)
        
        # Démarrer le monitoring
        success = self.firewall.start_monitoring()
        
        if not success:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.RED}Échec du démarrage du monitoring{Style.RESET_ALL}")
            else:
                print("Échec du démarrage du monitoring")
            return
        
        self.monitoring_active = True
        
        try:
            # Header pour les logs
            print(f"{'Heure':>8} | {'Statut':>10} | {'Source':>15} -> {'Destination':>20} | Proto")
            print("-" * 80)
            
            if duration:
                print(f"Monitoring pendant {duration} secondes... (Ctrl+C pour arrêter)")
                time.sleep(duration)
            else:
                print("Monitoring en cours... (Ctrl+C pour arrêter)")
                while True:
                    time.sleep(1)
        
        except KeyboardInterrupt:
            pass
        
        finally:
            # Arrêter le monitoring
            self.firewall.stop_monitoring()
            self.monitoring_active = False
            
            if COLORAMA_AVAILABLE:
                print(f"\n{Fore.GREEN}Monitoring arrêté{Style.RESET_ALL}")
            else:
                print("\nMonitoring arrêté")
            
            # Afficher les statistiques finales
            stats = self.firewall.get_statistics()
            print(f"Connexions surveillées: {stats['connections_monitored']}")
            print(f"Connexions bloquées: {stats['connections_blocked']}")
    
    def add_ip_command(self, ip_address: str, reason: str = "Ajout manuel") -> None:
        """
        Ajoute une IP à la blocklist.
        
        Args:
            ip_address: IP à bloquer
            reason: Raison du blocage
        """
        if not is_valid_ip(ip_address):
            if COLORAMA_AVAILABLE:
                print(f"{Fore.RED}Erreur: IP invalide '{ip_address}'{Style.RESET_ALL}")
            else:
                print(f"Erreur: IP invalide '{ip_address}'")
            return
        
        success = self.firewall.add_ip_to_blocklist(ip_address, reason)
        
        if success:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.GREEN}✅ IP {ip_address} ajoutée à la blocklist{Style.RESET_ALL}")
            else:
                print(f"✅ IP {ip_address} ajoutée à la blocklist")
        else:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.RED}❌ Échec de l'ajout de l'IP{Style.RESET_ALL}")
            else:
                print("❌ Échec de l'ajout de l'IP")
    
    def remove_ip_command(self, ip_address: str) -> None:
        """
        Retire une IP de la blocklist.
        
        Args:
            ip_address: IP à débloquer
        """
        success = self.firewall.remove_ip_from_blocklist(ip_address)
        
        if success:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.GREEN}✅ IP {ip_address} retirée de la blocklist{Style.RESET_ALL}")
            else:
                print(f"✅ IP {ip_address} retirée de la blocklist")
        else:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.YELLOW}⚠️  IP {ip_address} non trouvée dans la blocklist{Style.RESET_ALL}")
            else:
                print(f"⚠️ IP {ip_address} non trouvée dans la blocklist")
    
    def test_command(self) -> None:
        """Crée et teste le fichier EICAR."""
        if COLORAMA_AVAILABLE:
            print(f"{Fore.BLUE}🧪 Création du fichier test EICAR...{Style.RESET_ALL}")
        else:
            print("🧪 Création du fichier test EICAR...")
        
        # Créer le fichier EICAR
        test_file = "test_files/eicar.txt"
        success = self.antivirus.create_eicar_test_file(test_file)
        
        if not success:
            if COLORAMA_AVAILABLE:
                print(f"{Fore.RED}❌ Impossible de créer le fichier EICAR{Style.RESET_ALL}")
            else:
                print("❌ Impossible de créer le fichier EICAR")
            return
        
        # Scanner le fichier créé
        print("Scan du fichier test...")
        self.scan_command("test_files", auto_quarantine=True, verbose=True)
    
    def logs_command(self, lines: int = 20, log_type: str = 'both') -> None:
        """
        Affiche les logs récents.
        
        Args:
            lines: Nombre de lignes à afficher
            log_type: Type de log ('antivirus', 'firewall', 'both')
        """
        if COLORAMA_AVAILABLE:
            print(f"{Fore.BLUE}📋 Logs récents ({log_type}):{Style.RESET_ALL}")
        else:
            print(f"📋 Logs récents ({log_type}):")
        
        log_files = []
        if log_type in ['both', 'antivirus']:
            log_files.append(('Antivirus', self.config['antivirus'].get('log_file', 'logs/antivirus.log')))
        if log_type in ['both', 'firewall']:
            log_files.append(('Firewall', self.config['firewall'].get('log_file', 'logs/firewall.log')))
        
        for log_name, log_file in log_files:
            if os.path.exists(log_file):
                print(f"\n--- {log_name} ({log_file}) ---")
                try:
                    with open(log_file, 'r', encoding='utf-8') as f:
                        log_lines = f.readlines()[-lines:]
                        for line in log_lines:
                            # Colorier selon le niveau de log si possible
                            if COLORAMA_AVAILABLE:
                                if 'ERROR' in line:
                                    print(f"{Fore.RED}{line.strip()}{Style.RESET_ALL}")
                                elif 'WARNING' in line:
                                    print(f"{Fore.YELLOW}{line.strip()}{Style.RESET_ALL}")
                                elif 'MALWARE' in line or 'BLOCKED' in line:
                                    print(f"{Fore.MAGENTA}{line.strip()}{Style.RESET_ALL}")
                                else:
                                    print(line.strip())
                            else:
                                print(line.strip())
                except Exception as e:
                    print(f"Erreur lors de la lecture de {log_file}: {e}")
            else:
                print(f"Fichier de log non trouvé: {log_file}")
    
    def analytics_command(self, show_recommendations: bool = True, 
                         generate_charts: bool = True) -> None:
        """
        Affiche l'analyse avancée et génère le rapport
        
        Args:
            show_recommendations: Afficher les recommandations
            generate_charts: Générer les graphiques
        """
        if COLORAMA_AVAILABLE:
            print(f"{Fore.BLUE}📊 Analyse des données de sécurité...{Style.RESET_ALL}\n")
        else:
            print("📊 Analyse des données de sécurité...\n")
        
        # Analyser les performances
        perf_data = self.analytics.analyze_performance()
        
        if COLORAMA_AVAILABLE:
            print(f"{Fore.GREEN}{Style.BRIGHT}=== PERFORMANCE ==={Style.RESET_ALL}")
        else:
            print("=== PERFORMANCE ===")
        
        print(f"Total de scans effectués: {perf_data['total_scans']}")
        print(f"Fichiers scannés: {perf_data['total_files_scanned']}")
        print(f"Menaces détectées: {perf_data['total_threats_detected']}")
        print(f"  - Malwares confirmés: {perf_data['files_infected']}")
        print(f"  - Fichiers suspects: {perf_data['files_suspicious']}")
        print(f"Vitesse moyenne: {perf_data['average_speed']:.1f} fichiers/s")
        print(f"Temps moyen de scan: {perf_data['average_scan_time']:.2f}s")
        print(f"Taux de détection: {perf_data['detection_rate']:.2f}%")
        print()
        
        # Analyser les patterns malware
        patterns = self.analytics.analyze_malware_patterns()
        
        if COLORAMA_AVAILABLE:
            print(f"{Fore.RED}{Style.BRIGHT}=== PATTERNS MALWARE ==={Style.RESET_ALL}")
        else:
            print("=== PATTERNS MALWARE ===")
        
        print(f"Total malwares: {patterns['total_malware_detected']}")
        print(f"Total suspects: {patterns['total_suspicious']}")
        
        if patterns['malware_types']:
            print("\nTypes de malware les plus fréquents:")
            for malware_type, count in list(patterns['malware_types'].items())[:5]:
                print(f"  - {malware_type}: {count} occurrences")
        
        if patterns['infection_by_extension']:
            print("\nExtensions les plus infectées:")
            for ext, count in list(patterns['infection_by_extension'].items())[:5]:
                print(f"  - {ext}: {count} fichiers")
        
        print()
        
        # Afficher les recommandations
        if show_recommendations:
            recommendations = self.analytics.generate_recommendations()
            
            if COLORAMA_AVAILABLE:
                print(f"{Fore.YELLOW}{Style.BRIGHT}=== RECOMMANDATIONS ==={Style.RESET_ALL}\n")
            else:
                print("=== RECOMMANDATIONS ===\n")
            
            if recommendations:
                for rec in recommendations:
                    priority_color = {
                        'CRITICAL': Fore.RED,
                        'HIGH': Fore.MAGENTA,
                        'MEDIUM': Fore.YELLOW,
                        'LOW': Fore.GREEN
                    }.get(rec['priority'], Fore.WHITE) if COLORAMA_AVAILABLE else ""
                    
                    reset = Style.RESET_ALL if COLORAMA_AVAILABLE else ""
                    
                    print(f"{priority_color}[{rec['priority']}]{reset} {rec['title']}")
                    print(f"  Catégorie: {rec['category']}")
                    print(f"  {rec['description']}")
                    print(f"  Impact: {rec['impact']}")
                    print()
            else:
                print("✅ Aucune recommandation particulière. Système optimal.\n")
        
        # Générer les graphiques et rapport
        if generate_charts:
            try:
                report_dir = self.analytics.generate_comprehensive_report()
                
                if COLORAMA_AVAILABLE:
                    print(f"\n{Fore.GREEN}✅ Rapport complet généré dans: {report_dir}/{Style.RESET_ALL}")
                else:
                    print(f"\n✅ Rapport complet généré dans: {report_dir}/")
                
                print(f"   Ouvrez analytics/analytics_report.html pour voir le rapport détaillé")
            except Exception as e:
                if COLORAMA_AVAILABLE:
                    print(f"\n{Fore.YELLOW}⚠️ Impossible de générer les graphiques: {e}{Style.RESET_ALL}")
                    print(f"{Fore.YELLOW}   Installez matplotlib: pip install matplotlib{Style.RESET_ALL}")
                else:
                    print(f"\n⚠️ Impossible de générer les graphiques: {e}")
                    print("   Installez matplotlib: pip install matplotlib")


def main():
    """Fonction principale avec parsing des arguments CLI."""
    parser = argparse.ArgumentParser(
        description='CyberSec Antivirus + Firewall - Projet Académique 3GLD',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  %(prog)s scan ./documents                 # Scanner le dossier documents
  %(prog)s monitor --duration 60           # Monitoring firewall 60 secondes
  %(prog)s add-ip 192.168.1.100 --reason "Activité suspecte"
  %(prog)s test                            # Tester avec fichier EICAR
  %(prog)s status                          # Afficher le statut système
  %(prog)s logs --lines 50 --type firewall # Afficher 50 lignes de logs firewall
        """
    )
    
    # Arguments globaux
    parser.add_argument('--config', '-c', default='config.json',
                       help='Fichier de configuration (défaut: config.json)')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Mode verbose - affichage détaillé')
    parser.add_argument('--quiet', '-q', action='store_true',
                       help='Mode silencieux - affichage minimal')
    
    # Sous-commandes
    subparsers = parser.add_subparsers(dest='command', help='Commandes disponibles')
    
    # Commande scan
    scan_parser = subparsers.add_parser('scan', help='Scanner un répertoire')
    scan_parser.add_argument('directory', help='Répertoire à scanner')
    scan_parser.add_argument('--no-quarantine', action='store_true',
                           help='Ne pas mettre en quarantaine automatiquement')
    
    # Commande monitor
    monitor_parser = subparsers.add_parser('monitor', help='Démarrer le monitoring firewall')
    monitor_parser.add_argument('--duration', '-d', type=int,
                              help='Durée en secondes (infini si non spécifié)')
    
    # Commande add-ip
    add_ip_parser = subparsers.add_parser('add-ip', help='Ajouter une IP à la blocklist')
    add_ip_parser.add_argument('ip', help='Adresse IP à bloquer')
    add_ip_parser.add_argument('--reason', '-r', default='Ajout manuel',
                             help='Raison du blocage')
    
    # Commande remove-ip
    remove_ip_parser = subparsers.add_parser('remove-ip', help='Retirer une IP de la blocklist')
    remove_ip_parser.add_argument('ip', help='Adresse IP à débloquer')
    
    # Commande status
    subparsers.add_parser('status', help='Afficher le statut du système')
    
    # Commande test
    subparsers.add_parser('test', help='Créer et tester avec le fichier EICAR')
    
    # Commande logs
    logs_parser = subparsers.add_parser('logs', help='Afficher les logs récents')
    logs_parser.add_argument('--lines', '-l', type=int, default=20,
                           help='Nombre de lignes à afficher (défaut: 20)')
    logs_parser.add_argument('--type', '-t', choices=['antivirus', 'firewall', 'both'],
                           default='both', help='Type de logs à afficher')
    
    # Commande analytics
    analytics_parser = subparsers.add_parser('analytics',
                                            help="Générer un rapport d'analyse avancé")
    analytics_parser.add_argument('--no-recommendations', action='store_true',
                                 help='Ne pas afficher les recommandations')
    analytics_parser.add_argument('--no-charts', action='store_true',
                                 help='Ne pas générer les graphiques')
    
    # Commande interactive (nouvelle)
    interactive_parser = subparsers.add_parser('interactive', 
                                             help="Lancer l'interface interactive avec menu")
    
    # Parser les arguments
    args = parser.parse_args()
    
    # Vérification des modes incompatibles
    if args.verbose and args.quiet:
        print("❌ Les modes verbose (-v) et silencieux (-q) sont incompatibles")
        return
    
    # Si aucune commande, afficher l'aide et le statut
    if args.command is None:
        # Créer l'instance CLI pour afficher le banner et le statut
        try:
            cli = CyberSecurityCLI(args.config, verbose=args.verbose, quiet=args.quiet)
            cli._print_banner()
            cli._print_status()
        except Exception as e:
            if not args.quiet:
                print(f"Erreur d'initialisation: {e}")
                print("Utilisez --help pour voir les options disponibles")
        return
    
    # Initialiser l'interface CLI
    try:
        cli = CyberSecurityCLI(args.config, verbose=args.verbose, quiet=args.quiet)
    except Exception as e:
        if not args.quiet:
            print(f"Erreur d'initialisation: {e}")
        return
    
    # Exécuter la commande demandée
    try:
        if args.command == 'scan':
            cli.scan_command(args.directory, not args.no_quarantine, args.verbose)
        
        elif args.command == 'monitor':
            cli.monitor_command(args.duration)
        
        elif args.command == 'add-ip':
            cli.add_ip_command(args.ip, args.reason)
        
        elif args.command == 'remove-ip':
            cli.remove_ip_command(args.ip)
        
        elif args.command == 'status':
            cli._print_banner()
            cli._print_status()
        
        elif args.command == 'test':
            cli.test_command()
        
        elif args.command == 'logs':
            cli.logs_command(args.lines, args.type)
        
        elif args.command == 'analytics':
            cli.analytics_command(
                show_recommendations=not args.no_recommendations,
                generate_charts=not args.no_charts
            )
        
        elif args.command == 'interactive':
            # Lancer l'interface interactive
            from .cli_interactive import InteractiveCLI
            interactive_cli = InteractiveCLI(
                config_path=args.config,
                verbose=args.verbose,
                quiet=args.quiet
            )
            interactive_cli.run()
        
        else:
            if not args.quiet:
                print(f"Commande inconnue: {args.command}")
                parser.print_help()
    
    except KeyboardInterrupt:
        print("\nInterruption par l'utilisateur")
    except Exception as e:
        if args.verbose:
            import traceback
            traceback.print_exc()
        else:
            print(f"Erreur: {e}")


if __name__ == '__main__':
    main()