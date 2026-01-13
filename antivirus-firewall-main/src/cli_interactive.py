"""
Interface CLI interactive avec menu pour le système de cybersécurité
Propose un menu interactif avec toutes les fonctionnalités disponibles

Cette interface remplace l'interface en ligne de commande classique
par un menu interactif plus convivial pour les utilisateurs.
"""

import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, List

# Imports locaux
from .logger import get_logger
from .antivirus import AntivirusScanner
from .firewall import FirewallMonitor
from .notifications import NotificationManager
from .dashboard import SecurityDashboard
from .html_exporter import HTMLExporter
from .utils import load_json_file, is_valid_ip

# Import conditionnel de colorama
try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    class _DummyColor:
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = ""
        BRIGHT = ""
        RESET_ALL = ""
    
    Fore = Back = Style = _DummyColor()


class InteractiveCLI:
    """
    Interface CLI interactive avec système de menus
    
    Propose un menu principal avec toutes les fonctionnalités
    du système de cybersécurité de manière intuitive.
    """
    
    def __init__(self, config_path: str = "config.json", verbose: bool = False, quiet: bool = False):
        """
        Initialise l'interface CLI interactive
        
        Args:
            config_path: Chemin vers le fichier de configuration
            verbose: Active le mode verbose (-v)
            quiet: Active le mode silencieux (-q)
        """
        self.verbose = verbose
        self.quiet = quiet
        self.config = self._load_config(config_path)
        
        # Logger avec fallback
        try:
            self.logger = get_logger(__name__)
        except Exception:
            import logging
            self.logger = logging.getLogger(__name__)
        
        # Initialisation des composants
        self.antivirus = AntivirusScanner(self.config.get('antivirus', {}))
        self.firewall = FirewallMonitor(self.config.get('firewall', {}))
        self.notifications = NotificationManager(self.config.get('notifications', {}))
        self.dashboard = SecurityDashboard(self.config.get('dashboard', {}))
        self.html_exporter = HTMLExporter(self.config.get('export', {}))
        
        # Statistiques de session
        self.session_stats = {
            'start_time': datetime.now(),
            'scans_performed': 0,
            'threats_found': 0,
            'files_scanned': 0,
            'ips_blocked': 0
        }
    
    def _load_config(self, config_path: str) -> Dict[str, Any]:
        """Charge la configuration depuis le fichier JSON"""
        default_config = {
            'antivirus': {'quarantine_dir': 'quarantine'},
            'firewall': {'block_list_file': 'blocked_ips.txt'},
            'notifications': {'enabled': True, 'sound': True},
            'dashboard': {'refresh_interval': 5},
            'export': {'html_dir': 'exports'},
            'logging': {'level': 'INFO', 'file': 'security.log'}
        }
        
        try:
            if os.path.exists(config_path):
                config = load_json_file(config_path)
                # Ajouter les valeurs par défaut manquantes
                for key, value in default_config.items():
                    if key not in config:
                        config[key] = value
            else:
                config = default_config
                
            # Initialiser le logging
            try:
                from src.utils.logging_config import init_logging
                init_logging(config.get('logging', {}))
            except Exception:
                # Fallback vers logging basique
                import logging
                logging.basicConfig(
                    level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
                )
                
            return config
            
        except Exception as e:
            # En cas d'erreur, utiliser la config par défaut et logging basique
            import logging
            logging.basicConfig(
                level=logging.INFO,
                format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            if not hasattr(self, 'quiet') or not self.quiet:
                print(f"Configuration par defaut utilisee: {e}")
            return default_config
    
    def _print_header(self):
        """Affiche l'en-tête du programme"""
        if self.quiet:
            return
            
        header = f"""
{Fore.CYAN}{Style.BRIGHT}╔═══════════════════════════════════════════════════════════════╗
║                    🛡️  SYSTÈME DE CYBERSÉCURITÉ 🛡️              ║
║                   Antivirus + Firewall Intégré                  ║
║                                                                 ║
║               👤 Projet Sécurité des Systèmes - 3GLD            ║
║               📅 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}                        ║
╚═══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(header)
    
    def _print_menu(self):
        """Affiche le menu principal"""
        if self.quiet:
            return
            
        menu = f"""
{Fore.WHITE}{Style.BRIGHT}📋 MENU PRINCIPAL:{Style.RESET_ALL}

{Fore.GREEN} 1.{Style.RESET_ALL} 🔍 Scanner un répertoire (Antivirus)
{Fore.GREEN} 2.{Style.RESET_ALL} 🔥 Démarrer le monitoring firewall
{Fore.GREEN} 3.{Style.RESET_ALL} 🚫 Gérer la liste des IPs bloquées
{Fore.GREEN} 4.{Style.RESET_ALL} 📊 Afficher le dashboard
{Fore.GREEN} 5.{Style.RESET_ALL} 📝 Consulter les logs
{Fore.GREEN} 6.{Style.RESET_ALL} 📈 Exporter les logs en HTML
{Fore.GREEN} 7.{Style.RESET_ALL} ⚙️  Configuration du système
{Fore.GREEN} 8.{Style.RESET_ALL} 🧪 Tests et diagnostics
{Fore.GREEN} 9.{Style.RESET_ALL} 📱 Paramètres notifications
{Fore.RED}10.{Style.RESET_ALL} 🚪 Quitter

{Fore.YELLOW}💡 Tip: Utilisez -v pour plus de détails, -q pour mode silencieux{Style.RESET_ALL}
"""
        print(menu)
    
    def _get_user_choice(self) -> str:
        """Récupère le choix de l'utilisateur"""
        try:
            choice = input(f"\n{Fore.CYAN}➤ Votre choix (1-10): {Style.RESET_ALL}").strip()
            return choice
        except KeyboardInterrupt:
            print(f"\n\n{Fore.YELLOW}👋 Au revoir !{Style.RESET_ALL}")
            sys.exit(0)
        except EOFError:
            return "10"  # Quitter
    
    def _scan_directory(self):
        """Option 1: Scanner un répertoire"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}🔍 SCANNER ANTIVIRUS{Style.RESET_ALL}")
        
        # Demander le répertoire à scanner
        while True:
            directory = input(f"{Fore.CYAN}📂 Répertoire à scanner (ou 'retour'): {Style.RESET_ALL}").strip()
            
            if directory.lower() == 'retour':
                return
            
            if not directory:
                directory = "."
            
            if not os.path.exists(directory):
                print(f"{Fore.RED}❌ Répertoire introuvable: {directory}{Style.RESET_ALL}")
                continue
            
            break
        
        try:
            if self.verbose:
                print(f"{Fore.YELLOW}🔄 Début du scan de {directory}...{Style.RESET_ALL}")
            
            # Lancement du scan
            results = self.antivirus.scan_directory(directory)
            
            # Mise à jour des statistiques
            self.session_stats['scans_performed'] += 1
            self.session_stats['files_scanned'] += results.get('files_scanned', 0)
            threats = results.get('threats_found', [])
            self.session_stats['threats_found'] += len(threats)
            
            # Affichage des résultats
            if not self.quiet:
                self._display_scan_results(results)
            
            # Notifications si menaces trouvées
            if threats:
                self.notifications.send_threat_alert(len(threats), threats)
        
        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            if not self.quiet:
                print(f"{Fore.RED}❌ Erreur lors du scan: {e}{Style.RESET_ALL}")
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _display_scan_results(self, results: Dict[str, Any]):
        """Affiche les résultats d'un scan"""
        files_scanned = results.get('files_scanned', 0)
        threats = results.get('threats_found', [])
        scan_time = results.get('scan_time', 0)
        
        print(f"\n{Fore.GREEN}{Style.BRIGHT}📋 RÉSULTATS DU SCAN:{Style.RESET_ALL}")
        print(f"  📁 Fichiers scannés: {Fore.CYAN}{files_scanned:,}{Style.RESET_ALL}")
        print(f"  ⏱️  Temps de scan: {Fore.CYAN}{scan_time:.2f}s{Style.RESET_ALL}")
        print(f"  🚨 Menaces trouvées: {Fore.RED if threats else Fore.GREEN}{len(threats)}{Style.RESET_ALL}")
        
        if threats and self.verbose:
            print(f"\n{Fore.RED}{Style.BRIGHT}🚨 DÉTAILS DES MENACES:{Style.RESET_ALL}")
            for i, threat in enumerate(threats, 1):
                print(f"  {i}. {Fore.RED}{threat.get('file', 'N/A')}{Style.RESET_ALL}")
                print(f"     Type: {threat.get('type', 'Inconnu')}")
                print(f"     Signature: {threat.get('signature', 'N/A')}")
    
    def _firewall_monitor(self):
        """Option 2: Démarrer le monitoring firewall"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}🔥 MONITORING FIREWALL{Style.RESET_ALL}")
        
        duration = input(f"{Fore.CYAN}⏱️  Durée du monitoring en secondes (10 par défaut): {Style.RESET_ALL}").strip()
        
        try:
            duration = int(duration) if duration else 10
        except ValueError:
            duration = 10
        
        if self.verbose:
            print(f"{Fore.YELLOW}🔄 Démarrage du monitoring pour {duration}s...{Style.RESET_ALL}")
        
        try:
            # Démarrage du monitoring
            results = self.firewall.start_monitoring(duration=duration)
            
            # Affichage des résultats
            if not self.quiet:
                self._display_firewall_results(results)
        
        except Exception as e:
            self.logger.error(f"Erreur lors du monitoring: {e}")
            if not self.quiet:
                print(f"{Fore.RED}❌ Erreur lors du monitoring: {e}{Style.RESET_ALL}")
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _display_firewall_results(self, results: Dict[str, Any]):
        """Affiche les résultats du monitoring firewall"""
        connections = results.get('connections_monitored', 0)
        blocked = results.get('connections_blocked', 0)
        
        print(f"\n{Fore.GREEN}{Style.BRIGHT}📋 RÉSULTATS DU MONITORING:{Style.RESET_ALL}")
        print(f"  🔗 Connexions surveillées: {Fore.CYAN}{connections:,}{Style.RESET_ALL}")
        print(f"  🚫 Connexions bloquées: {Fore.RED if blocked else Fore.GREEN}{blocked}{Style.RESET_ALL}")
    
    def _manage_blocked_ips(self):
        """Option 3: Gérer la liste des IPs bloquées"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}🚫 GESTION DES IPS BLOQUÉES{Style.RESET_ALL}")
        
        while True:
            print(f"\n{Fore.WHITE}Actions disponibles:{Style.RESET_ALL}")
            print(f"  1. Lister les IPs bloquées")
            print(f"  2. Ajouter une IP")
            print(f"  3. Supprimer une IP")
            print(f"  4. Retour au menu principal")
            
            choice = input(f"{Fore.CYAN}➤ Action (1-4): {Style.RESET_ALL}").strip()
            
            if choice == "1":
                self._list_blocked_ips()
            elif choice == "2":
                self._add_blocked_ip()
            elif choice == "3":
                self._remove_blocked_ip()
            elif choice == "4":
                break
            else:
                print(f"{Fore.RED}❌ Choix invalide{Style.RESET_ALL}")
    
    def _list_blocked_ips(self):
        """Liste les IPs bloquées"""
        try:
            blocked_ips = list(self.firewall.blocklist.blocked_ips)
            
            if not blocked_ips:
                print(f"{Fore.GREEN}✅ Aucune IP bloquée{Style.RESET_ALL}")
                return
            
            print(f"\n{Fore.YELLOW}📋 IPs actuellement bloquées:{Style.RESET_ALL}")
            for i, ip in enumerate(blocked_ips, 1):
                print(f"  {i}. {Fore.RED}{ip}{Style.RESET_ALL}")
        
        except Exception as e:
            print(f"{Fore.RED}❌ Erreur: {e}{Style.RESET_ALL}")
    
    def _add_blocked_ip(self):
        """Ajoute une IP à la liste de blocage"""
        ip = input(f"{Fore.CYAN}🔒 IP à bloquer: {Style.RESET_ALL}").strip()
        
        if not is_valid_ip(ip):
            print(f"{Fore.RED}❌ IP invalide: {ip}{Style.RESET_ALL}")
            return
        
        try:
            self.firewall.blocklist.add_ip(ip, reason="Ajout manuel via CLI")
            self.session_stats['ips_blocked'] += 1
            print(f"{Fore.GREEN}✅ IP {ip} bloquée avec succès{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}❌ Erreur: {e}{Style.RESET_ALL}")
    
    def _remove_blocked_ip(self):
        """Supprime une IP de la liste de blocage"""
        ip = input(f"{Fore.CYAN}🔓 IP à débloquer: {Style.RESET_ALL}").strip()
        
        try:
            success = self.firewall.blocklist.remove_ip(ip)
            if success:
                print(f"{Fore.GREEN}✅ IP {ip} débloquée avec succès{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}⚠️  L'IP {ip} n'est pas dans la liste de blocage{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}❌ Erreur: {e}{Style.RESET_ALL}")
    
    def _show_dashboard(self):
        """Option 4: Afficher le dashboard"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}📊 DASHBOARD SYSTÈME{Style.RESET_ALL}")
        
        try:
            # Mise à jour du dashboard avec les stats de session
            dashboard_data = self.dashboard.get_dashboard_data()
            dashboard_data.update(self.session_stats)
            
            # Affichage du dashboard
            self.dashboard.display_dashboard(dashboard_data)
        
        except Exception as e:
            self.logger.error(f"Erreur dashboard: {e}")
            if not self.quiet:
                print(f"{Fore.RED}❌ Erreur lors de l'affichage du dashboard: {e}{Style.RESET_ALL}")
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _view_logs(self):
        """Option 5: Consulter les logs"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}📝 CONSULTATION DES LOGS{Style.RESET_ALL}")
        
        # Demander le nombre de lignes
        nb_lines = input(f"{Fore.CYAN}📄 Nombre de lignes (50 par défaut): {Style.RESET_ALL}").strip()
        
        try:
            nb_lines = int(nb_lines) if nb_lines else 50
        except ValueError:
            nb_lines = 50
        
        try:
            # Lecture des logs
            logs = self._read_recent_logs(nb_lines)
            
            if not logs:
                print(f"{Fore.YELLOW}📭 Aucun log récent trouvé{Style.RESET_ALL}")
                return
            
            print(f"\n{Fore.GREEN}📋 {len(logs)} logs récents:{Style.RESET_ALL}")
            for log in logs[-20:]:  # Affiche les 20 plus récents
                timestamp = log.get('timestamp', 'N/A')
                level = log.get('levelname', 'INFO')
                message = log.get('message', '')
                
                # Couleur selon le niveau
                color = Fore.WHITE
                if level == 'WARNING':
                    color = Fore.YELLOW
                elif level == 'ERROR':
                    color = Fore.RED
                elif level == 'CRITICAL':
                    color = Fore.MAGENTA
                
                print(f"  {color}[{timestamp}] {level}: {message}{Style.RESET_ALL}")
        
        except Exception as e:
            self.logger.error(f"Erreur lecture logs: {e}")
            if not self.quiet:
                print(f"{Fore.RED}❌ Erreur lors de la lecture des logs: {e}{Style.RESET_ALL}")
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _read_recent_logs(self, nb_lines: int = 50) -> List[Dict[str, Any]]:
        """Lit les logs récents depuis le fichier de log"""
        log_file = "security.log"
        logs = []
        
        try:
            if os.path.exists(log_file):
                with open(log_file, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
                    
                for line in lines[-nb_lines:]:
                    try:
                        log_entry = json.loads(line.strip())
                        logs.append(log_entry)
                    except json.JSONDecodeError:
                        continue
        
        except Exception as e:
            self.logger.error(f"Erreur lecture fichier log: {e}")
        
        return logs
    
    def _export_html(self):
        """Option 6: Exporter les logs en HTML"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}📈 EXPORT HTML{Style.RESET_ALL}")
        
        try:
            # Export des logs
            output_file = self.html_exporter.export_logs_to_html()
            
            if not self.quiet:
                print(f"{Fore.GREEN}✅ Export réussi: {output_file}{Style.RESET_ALL}")
                
                # Proposer d'ouvrir le fichier
                open_file = input(f"{Fore.CYAN}🌐 Ouvrir dans le navigateur ? (o/N): {Style.RESET_ALL}").strip().lower()
                
                if open_file == 'o':
                    import webbrowser
                    webbrowser.open(f"file://{os.path.abspath(output_file)}")
        
        except Exception as e:
            self.logger.error(f"Erreur export HTML: {e}")
            if not self.quiet:
                print(f"{Fore.RED}❌ Erreur lors de l'export: {e}{Style.RESET_ALL}")
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _system_config(self):
        """Option 7: Configuration du système"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}⚙️  CONFIGURATION SYSTÈME{Style.RESET_ALL}")
        
        print(f"\n{Fore.GREEN}📋 Configuration actuelle:{Style.RESET_ALL}")
        print(json.dumps(self.config, indent=2, ensure_ascii=False))
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _run_tests(self):
        """Option 8: Tests et diagnostics"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}🧪 TESTS ET DIAGNOSTICS{Style.RESET_ALL}")
        
        try:
            # Test EICAR
            print(f"{Fore.YELLOW}🔬 Test de détection EICAR...{Style.RESET_ALL}")
            eicar_result = self.antivirus.create_and_test_eicar()
            
            if eicar_result.get('detected', False):
                print(f"{Fore.GREEN}✅ EICAR détecté correctement{Style.RESET_ALL}")
            else:
                print(f"{Fore.RED}❌ EICAR non détecté{Style.RESET_ALL}")
            
            # Test connectivité firewall
            print(f"{Fore.YELLOW}🔬 Test connectivité firewall...{Style.RESET_ALL}")
            firewall_test = self.firewall.test_connectivity()
            
            if firewall_test.get('success', False):
                print(f"{Fore.GREEN}✅ Firewall fonctionnel{Style.RESET_ALL}")
            else:
                print(f"{Fore.RED}❌ Problème firewall{Style.RESET_ALL}")
        
        except Exception as e:
            self.logger.error(f"Erreur tests: {e}")
            if not self.quiet:
                print(f"{Fore.RED}❌ Erreur lors des tests: {e}{Style.RESET_ALL}")
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _notification_settings(self):
        """Option 9: Paramètres des notifications"""
        if not self.quiet:
            print(f"\n{Fore.BLUE}{Style.BRIGHT}📱 PARAMÈTRES NOTIFICATIONS{Style.RESET_ALL}")
        
        try:
            # Affichage des paramètres actuels
            current_settings = self.notifications.get_settings()
            
            print(f"\n{Fore.GREEN}⚙️  Paramètres actuels:{Style.RESET_ALL}")
            for key, value in current_settings.items():
                status = "✅" if value else "❌"
                print(f"  {status} {key}: {value}")
            
            # Proposer modifications
            modify = input(f"\n{Fore.CYAN}📝 Modifier les paramètres ? (o/N): {Style.RESET_ALL}").strip().lower()
            
            if modify == 'o':
                self._modify_notification_settings()
        
        except Exception as e:
            self.logger.error(f"Erreur paramètres notifications: {e}")
            if not self.quiet:
                print(f"{Fore.RED}❌ Erreur: {e}{Style.RESET_ALL}")
        
        if not self.quiet:
            input(f"\n{Fore.YELLOW}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
    
    def _modify_notification_settings(self):
        """Modifier les paramètres de notifications"""
        try:
            enabled = input(f"{Fore.CYAN}📢 Activer les notifications ? (o/N): {Style.RESET_ALL}").strip().lower() == 'o'
            sound = input(f"{Fore.CYAN}🔊 Activer les sons ? (o/N): {Style.RESET_ALL}").strip().lower() == 'o'
            desktop = input(f"{Fore.CYAN}🖥️  Notifications desktop ? (o/N): {Style.RESET_ALL}").strip().lower() == 'o'
            
            # Mise à jour des paramètres
            new_settings = {
                'enabled': enabled,
                'sound': sound,
                'desktop': desktop
            }
            
            self.notifications.update_settings(new_settings)
            print(f"{Fore.GREEN}✅ Paramètres mis à jour{Style.RESET_ALL}")
        
        except Exception as e:
            print(f"{Fore.RED}❌ Erreur: {e}{Style.RESET_ALL}")
    
    def run(self):
        """Lance l'interface CLI interactive"""
        self._print_header()
        
        if not self.quiet:
            print(f"{Fore.GREEN}🚀 Interface CLI interactive démarrée{Style.RESET_ALL}")
            if self.verbose:
                print(f"{Fore.YELLOW}📊 Mode verbose activé{Style.RESET_ALL}")
            elif self.quiet:
                print(f"{Fore.BLUE}🔇 Mode silencieux activé{Style.RESET_ALL}")
        
        # Boucle principale du menu
        while True:
            try:
                self._print_menu()
                choice = self._get_user_choice()
                
                if choice == "1":
                    self._scan_directory()
                elif choice == "2":
                    self._firewall_monitor()
                elif choice == "3":
                    self._manage_blocked_ips()
                elif choice == "4":
                    self._show_dashboard()
                elif choice == "5":
                    self._view_logs()
                elif choice == "6":
                    self._export_html()
                elif choice == "7":
                    self._system_config()
                elif choice == "8":
                    self._run_tests()
                elif choice == "9":
                    self._notification_settings()
                elif choice == "10" or choice.lower() == 'q':
                    break
                else:
                    if not self.quiet:
                        print(f"{Fore.RED}❌ Choix invalide: {choice}{Style.RESET_ALL}")
            
            except KeyboardInterrupt:
                break
            except Exception as e:
                self.logger.error(f"Erreur interface: {e}")
                if not self.quiet:
                    print(f"{Fore.RED}❌ Erreur: {e}{Style.RESET_ALL}")
        
        # Message de fin
        if not self.quiet:
            session_duration = (datetime.now() - self.session_stats['start_time']).total_seconds()
            
            print(f"\n{Fore.CYAN}{Style.BRIGHT}📊 RÉSUMÉ DE SESSION:{Style.RESET_ALL}")
            print(f"  ⏱️  Durée: {session_duration:.1f}s")
            print(f"  🔍 Scans effectués: {self.session_stats['scans_performed']}")
            print(f"  📁 Fichiers analysés: {self.session_stats['files_scanned']:,}")
            print(f"  🚨 Menaces trouvées: {self.session_stats['threats_found']}")
            print(f"  🚫 IPs bloquées: {self.session_stats['ips_blocked']}")
            
            print(f"\n{Fore.GREEN}{Style.BRIGHT}👋 Au revoir ! Système sécurisé.{Style.RESET_ALL}")


def main():
    """Point d'entrée principal pour l'interface interactive"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Interface CLI interactive - Système de cybersécurité")
    parser.add_argument('-v', '--verbose', action='store_true', help='Mode verbose')
    parser.add_argument('-q', '--quiet', action='store_true', help='Mode silencieux')
    parser.add_argument('--config', default='config.json', help='Fichier de configuration')
    
    args = parser.parse_args()
    
    # Vérification des modes incompatibles
    if args.verbose and args.quiet:
        print("❌ Les modes verbose (-v) et silencieux (-q) sont incompatibles")
        sys.exit(1)
    
    # Lancement de l'interface
    cli = InteractiveCLI(
        config_path=args.config,
        verbose=args.verbose,
        quiet=args.quiet
    )
    
    cli.run()


if __name__ == "__main__":
    main()