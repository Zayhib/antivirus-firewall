"""
Module d'analyse avancée pour le système de cybersécurité

Ce module fournit des outils d'analyse approfondie :
- Génération de graphiques de performance
- Analyse des patterns de malware
- Recommandations de sécurité détaillées
- Export de rapports visuels
"""

import os
import json
import time
from datetime import datetime, timedelta
from typing import Dict, List, Any, Tuple
from collections import Counter, defaultdict
from pathlib import Path

try:
    import matplotlib
    matplotlib.use('Agg')  # Backend sans affichage pour serveur
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates
    from matplotlib.patches import Wedge
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False
    print("⚠️ matplotlib non disponible - Installez avec: pip install matplotlib")


class SecurityAnalytics:
    """
    Analyseur avancé pour les données de sécurité
    
    Génère des graphiques, analyse les patterns et fournit
    des recommandations basées sur les logs et statistiques.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialise l'analyseur
        
        Args:
            config: Configuration du système
        """
        self.config = config
        self.output_dir = "analytics"
        os.makedirs(self.output_dir, exist_ok=True)
        
        # Chemins des logs
        self.antivirus_log = config.get('antivirus', {}).get('log_file', 'logs/antivirus.log')
        self.firewall_log = config.get('firewall', {}).get('log_file', 'logs/firewall.log')
        self.security_log = 'logs/security.json'
        
        # Données collectées
        self.scan_data: List[Dict] = []
        self.malware_data: List[Dict] = []
        self.firewall_data: List[Dict] = []
    
    def collect_scan_data(self, scan_results: Dict[str, Any]) -> None:
        """
        Collecte les données d'un scan pour analyse future
        
        Args:
            scan_results: Résultats d'un scan antivirus
        """
        scan_entry = {
            'timestamp': datetime.now().isoformat(),
            'files_scanned': scan_results['summary']['files_scanned'],
            'files_infected': scan_results['summary']['files_infected'],
            'files_suspicious': scan_results['summary'].get('files_suspicious', 0),
            'total_size': scan_results['summary']['total_size_scanned'],
            'duration': scan_results['summary'].get('scan_duration', 0),
            'infected_files': scan_results.get('infected_files', []),
            'suspicious_files': scan_results.get('suspicious_files', [])
        }
        
        self.scan_data.append(scan_entry)
        
        # Sauvegarder
        self._save_analytics_data()
    
    def analyze_performance(self) -> Dict[str, Any]:
        """
        Analyse les performances du système
        
        Returns:
            dict: Métriques de performance
        """
        if not self.scan_data:
            return {
                'average_speed': 0,
                'total_files_scanned': 0,
                'total_threats_detected': 0,
                'average_scan_time': 0
            }
        
        total_files = sum(scan['files_scanned'] for scan in self.scan_data)
        total_infected = sum(scan['files_infected'] for scan in self.scan_data)
        total_suspicious = sum(scan['files_suspicious'] for scan in self.scan_data)
        total_duration = sum(scan['duration'] for scan in self.scan_data)
        
        avg_speed = total_files / total_duration if total_duration > 0 else 0
        avg_scan_time = total_duration / len(self.scan_data) if self.scan_data else 0
        
        return {
            'total_scans': len(self.scan_data),
            'total_files_scanned': total_files,
            'total_threats_detected': total_infected + total_suspicious,
            'files_infected': total_infected,
            'files_suspicious': total_suspicious,
            'average_speed': avg_speed,
            'average_scan_time': avg_scan_time,
            'detection_rate': (total_infected + total_suspicious) / total_files * 100 if total_files > 0 else 0
        }
    
    def analyze_malware_patterns(self) -> Dict[str, Any]:
        """
        Analyse les patterns des malwares détectés
        
        Returns:
            dict: Analyse des patterns
        """
        if not self.scan_data:
            return {
                'malware_types': {},
                'infection_by_extension': {},
                'most_common_threats': [],
                'temporal_patterns': {}
            }
        
        # Collecter tous les fichiers infectés
        all_infected = []
        all_suspicious = []
        
        for scan in self.scan_data:
            all_infected.extend(scan.get('infected_files', []))
            all_suspicious.extend(scan.get('suspicious_files', []))
        
        # Analyser les types de malware
        malware_types = Counter()
        for infected in all_infected:
            malware_name = infected.get('malware_name', 'Unknown')
            malware_types[malware_name] += 1
        
        # Analyser par extension
        extension_stats = Counter()
        for infected in all_infected + all_suspicious:
            file_path = infected.get('path', '')
            ext = Path(file_path).suffix.lower()
            if ext:
                extension_stats[ext] += 1
            else:
                extension_stats['[no extension]'] += 1
        
        # Analyser les raisons heuristiques
        heuristic_reasons = Counter()
        for suspicious in all_suspicious:
            for reason in suspicious.get('reasons', []):
                heuristic_reasons[reason] += 1
        
        # Patterns temporels
        hourly_detections = defaultdict(int)
        for scan in self.scan_data:
            timestamp = datetime.fromisoformat(scan['timestamp'])
            hour = timestamp.hour
            hourly_detections[hour] += scan['files_infected']
        
        return {
            'total_malware_detected': len(all_infected),
            'total_suspicious': len(all_suspicious),
            'malware_types': dict(malware_types.most_common(10)),
            'infection_by_extension': dict(extension_stats.most_common(10)),
            'heuristic_triggers': dict(heuristic_reasons.most_common(10)),
            'most_common_threats': malware_types.most_common(5),
            'temporal_patterns': dict(hourly_detections)
        }
    
    def generate_recommendations(self) -> List[Dict[str, str]]:
        """
        Génère des recommandations de sécurité basées sur l'analyse
        
        Returns:
            list: Liste de recommandations avec priorité
        """
        recommendations = []
        
        perf_data = self.analyze_performance()
        malware_patterns = self.analyze_malware_patterns()
        
        # Recommandation 1: Performance
        if perf_data['average_speed'] < 20:
            recommendations.append({
                'priority': 'HIGH',
                'category': 'Performance',
                'title': 'Optimisation de la vitesse de scan',
                'description': f"Vitesse actuelle: {perf_data['average_speed']:.1f} fichiers/s. "
                             f"Recommandé: Activer le scan multi-thread ou réduire la taille des chunks.",
                'impact': 'Amélioration du temps de réponse'
            })
        
        # Recommandation 2: Taux de détection
        if perf_data['detection_rate'] > 5:
            recommendations.append({
                'priority': 'CRITICAL',
                'category': 'Sécurité',
                'title': 'Taux d\'infection élevé détecté',
                'description': f"Taux de détection: {perf_data['detection_rate']:.2f}%. "
                             f"Action urgente requise pour nettoyer les sources d'infection.",
                'impact': 'Risque de propagation'
            })
        
        # Recommandation 3: Extensions dangereuses
        dangerous_extensions = ['.exe', '.dll', '.bat', '.cmd', '.vbs', '.js']
        risky_extensions = [ext for ext in malware_patterns.get('infection_by_extension', {}).keys()
                           if ext in dangerous_extensions]
        
        if risky_extensions:
            recommendations.append({
                'priority': 'HIGH',
                'category': 'Prévention',
                'title': 'Extensions dangereuses détectées',
                'description': f"Extensions à risque: {', '.join(risky_extensions)}. "
                             f"Recommandation: Bloquer l'exécution ou scanner plus fréquemment.",
                'impact': 'Réduction du risque d\'infection'
            })
        
        # Recommandation 4: Base de signatures
        if malware_patterns['total_malware_detected'] > 0:
            recommendations.append({
                'priority': 'MEDIUM',
                'category': 'Mise à jour',
                'title': 'Mettre à jour la base de signatures',
                'description': f"{malware_patterns['total_malware_detected']} malwares détectés. "
                             f"Assurez-vous d'avoir la dernière base de signatures.",
                'impact': 'Meilleure détection des nouvelles menaces'
            })
        
        # Recommandation 5: Analyse heuristique
        if malware_patterns['total_suspicious'] > malware_patterns['total_malware_detected']:
            recommendations.append({
                'priority': 'MEDIUM',
                'category': 'Configuration',
                'title': 'Ajuster la sensibilité heuristique',
                'description': f"{malware_patterns['total_suspicious']} fichiers suspects vs "
                             f"{malware_patterns['total_malware_detected']} confirmés. "
                             f"Considérer ajuster les seuils heuristiques.",
                'impact': 'Équilibre détection/faux positifs'
            })
        
        # Recommandation 6: Scans réguliers
        if len(self.scan_data) < 5:
            recommendations.append({
                'priority': 'LOW',
                'category': 'Pratiques',
                'title': 'Planifier des scans réguliers',
                'description': f"Seulement {len(self.scan_data)} scan(s) effectué(s). "
                             f"Recommandation: Automatiser les scans quotidiens.",
                'impact': 'Protection continue'
            })
        
        # Recommandation 7: Patterns temporels
        temporal = malware_patterns.get('temporal_patterns', {})
        if temporal:
            peak_hour = max(temporal.items(), key=lambda x: x[1])[0] if temporal else None
            if peak_hour is not None:
                recommendations.append({
                    'priority': 'LOW',
                    'category': 'Planification',
                    'title': 'Optimiser le timing des scans',
                    'description': f"Pic de détections à {peak_hour}h. "
                                 f"Planifier des scans avant ces heures critiques.",
                    'impact': 'Prévention proactive'
                })
        
        return recommendations
    
    def generate_performance_chart(self, output_file: str = None) -> str:
        """
        Génère un graphique de performance
        
        Args:
            output_file: Chemin du fichier de sortie
            
        Returns:
            str: Chemin du fichier généré
        """
        if not MATPLOTLIB_AVAILABLE:
            return ""
        
        if not self.scan_data:
            print("⚠️ Pas de données pour générer le graphique")
            return ""
        
        output_file = output_file or os.path.join(self.output_dir, 'performance_chart.png')
        
        # Préparer les données
        timestamps = [datetime.fromisoformat(scan['timestamp']) for scan in self.scan_data]
        files_scanned = [scan['files_scanned'] for scan in self.scan_data]
        speeds = [scan['files_scanned'] / scan['duration'] if scan['duration'] > 0 else 0 
                 for scan in self.scan_data]
        
        # Créer la figure avec 2 sous-graphiques
        fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 8))
        fig.suptitle('📊 Analyse de Performance - Antivirus', fontsize=16, fontweight='bold')
        
        # Graphique 1: Fichiers scannés par scan
        ax1.plot(timestamps, files_scanned, marker='o', color='#2196F3', linewidth=2, markersize=8)
        ax1.fill_between(timestamps, files_scanned, alpha=0.3, color='#2196F3')
        ax1.set_ylabel('Fichiers scannés', fontsize=12, fontweight='bold')
        ax1.set_title('Évolution du nombre de fichiers scannés', fontsize=12)
        ax1.grid(True, alpha=0.3)
        ax1.set_xlabel('')
        
        # Graphique 2: Vitesse de scan
        ax2.plot(timestamps, speeds, marker='s', color='#4CAF50', linewidth=2, markersize=8)
        ax2.fill_between(timestamps, speeds, alpha=0.3, color='#4CAF50')
        ax2.axhline(y=30, color='red', linestyle='--', label='Objectif: 30 fichiers/s', linewidth=2)
        ax2.set_ylabel('Vitesse (fichiers/s)', fontsize=12, fontweight='bold')
        ax2.set_xlabel('Date et Heure', fontsize=12, fontweight='bold')
        ax2.set_title('Vitesse de scan en temps réel', fontsize=12)
        ax2.legend()
        ax2.grid(True, alpha=0.3)
        
        # Formatter l'axe des dates
        for ax in [ax1, ax2]:
            ax.xaxis.set_major_formatter(mdates.DateFormatter('%d/%m %H:%M'))
            plt.setp(ax.xaxis.get_majorticklabels(), rotation=45, ha='right')
        
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        print(f"✅ Graphique de performance généré: {output_file}")
        return output_file
    
    def generate_threat_distribution_chart(self, output_file: str = None) -> str:
        """
        Génère un graphique de distribution des menaces
        
        Args:
            output_file: Chemin du fichier de sortie
            
        Returns:
            str: Chemin du fichier généré
        """
        if not MATPLOTLIB_AVAILABLE:
            return ""
        
        patterns = self.analyze_malware_patterns()
        
        if patterns['total_malware_detected'] == 0 and patterns['total_suspicious'] == 0:
            print("⚠️ Aucune menace détectée pour générer le graphique")
            return ""
        
        output_file = output_file or os.path.join(self.output_dir, 'threat_distribution.png')
        
        # Créer la figure avec 2 sous-graphiques
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
        fig.suptitle('🦠 Distribution des Menaces Détectées', fontsize=16, fontweight='bold')
        
        # Graphique 1: Types de malware (Pie chart)
        malware_types = patterns.get('malware_types', {})
        if malware_types:
            labels = list(malware_types.keys())
            sizes = list(malware_types.values())
            colors = plt.cm.Set3(range(len(labels)))
            
            wedges, texts, autotexts = ax1.pie(sizes, labels=labels, autopct='%1.1f%%',
                                                colors=colors, startangle=90)
            for autotext in autotexts:
                autotext.set_color('white')
                autotext.set_fontweight('bold')
            
            ax1.set_title('Répartition par Type de Malware', fontsize=12, fontweight='bold')
        else:
            ax1.text(0.5, 0.5, 'Aucun malware\ndétecté', ha='center', va='center',
                    fontsize=14, transform=ax1.transAxes)
            ax1.set_title('Répartition par Type de Malware', fontsize=12, fontweight='bold')
        
        # Graphique 2: Infections par extension (Bar chart)
        extension_stats = patterns.get('infection_by_extension', {})
        if extension_stats:
            extensions = list(extension_stats.keys())[:8]  # Top 8
            counts = list(extension_stats.values())[:8]
            
            bars = ax2.barh(extensions, counts, color='#FF5722')
            ax2.set_xlabel('Nombre de fichiers infectés', fontsize=12, fontweight='bold')
            ax2.set_title('Top Extensions Infectées', fontsize=12, fontweight='bold')
            ax2.grid(axis='x', alpha=0.3)
            
            # Ajouter les valeurs sur les barres
            for bar in bars:
                width = bar.get_width()
                ax2.text(width, bar.get_y() + bar.get_height()/2, 
                        f'{int(width)}', ha='left', va='center', fontweight='bold')
        else:
            ax2.text(0.5, 0.5, 'Aucune infection\npar extension', ha='center', va='center',
                    fontsize=14, transform=ax2.transAxes)
            ax2.set_title('Top Extensions Infectées', fontsize=12, fontweight='bold')
        
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        print(f"✅ Graphique de distribution généré: {output_file}")
        return output_file
    
    def generate_detection_timeline(self, output_file: str = None) -> str:
        """
        Génère une timeline des détections
        
        Args:
            output_file: Chemin du fichier de sortie
            
        Returns:
            str: Chemin du fichier généré
        """
        if not MATPLOTLIB_AVAILABLE:
            return ""
        
        if not self.scan_data:
            print("⚠️ Pas de données pour la timeline")
            return ""
        
        output_file = output_file or os.path.join(self.output_dir, 'detection_timeline.png')
        
        # Préparer les données
        timestamps = [datetime.fromisoformat(scan['timestamp']) for scan in self.scan_data]
        infected = [scan['files_infected'] for scan in self.scan_data]
        suspicious = [scan['files_suspicious'] for scan in self.scan_data]
        
        # Créer le graphique
        fig, ax = plt.subplots(figsize=(12, 6))
        fig.suptitle('📈 Timeline des Détections', fontsize=16, fontweight='bold')
        
        # Graphique empilé
        ax.bar(timestamps, infected, label='Fichiers infectés', color='#F44336', width=0.02)
        ax.bar(timestamps, suspicious, bottom=infected, label='Fichiers suspects', 
               color='#FFC107', width=0.02)
        
        ax.set_ylabel('Nombre de menaces', fontsize=12, fontweight='bold')
        ax.set_xlabel('Date et Heure', fontsize=12, fontweight='bold')
        ax.set_title('Évolution des détections dans le temps', fontsize=12)
        ax.legend()
        ax.grid(True, alpha=0.3, axis='y')
        
        # Formatter l'axe des dates
        ax.xaxis.set_major_formatter(mdates.DateFormatter('%d/%m %H:%M'))
        plt.setp(ax.xaxis.get_majorticklabels(), rotation=45, ha='right')
        
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        print(f"✅ Timeline de détection générée: {output_file}")
        return output_file
    
    def generate_comprehensive_report(self) -> str:
        """
        Génère un rapport complet avec tous les graphiques et analyses
        
        Returns:
            str: Chemin du dossier contenant le rapport
        """
        print("🔄 Génération du rapport d'analyse complet...")
        
        # Générer les graphiques
        perf_chart = self.generate_performance_chart()
        threat_chart = self.generate_threat_distribution_chart()
        timeline_chart = self.generate_detection_timeline()
        
        # Analyser les données
        perf_data = self.analyze_performance()
        malware_patterns = self.analyze_malware_patterns()
        recommendations = self.generate_recommendations()
        
        # Générer le rapport HTML
        html_report = self._generate_html_report(
            perf_data, malware_patterns, recommendations,
            perf_chart, threat_chart, timeline_chart
        )
        
        report_file = os.path.join(self.output_dir, 'analytics_report.html')
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(html_report)
        
        # Sauvegarder JSON
        json_report = {
            'generated_at': datetime.now().isoformat(),
            'performance': perf_data,
            'malware_patterns': malware_patterns,
            'recommendations': recommendations
        }
        
        json_file = os.path.join(self.output_dir, 'analytics_data.json')
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(json_report, f, indent=2, ensure_ascii=False)
        
        print(f"\n✅ Rapport d'analyse complet généré dans: {self.output_dir}/")
        print(f"   📄 HTML: {report_file}")
        print(f"   📊 JSON: {json_file}")
        if perf_chart:
            print(f"   📈 Graphiques: {len([p for p in [perf_chart, threat_chart, timeline_chart] if p])} fichiers")
        
        return self.output_dir
    
    def _generate_html_report(self, perf_data: Dict, malware_patterns: Dict,
                             recommendations: List[Dict], perf_chart: str,
                             threat_chart: str, timeline_chart: str) -> str:
        """Génère le rapport HTML"""
        
        # Convertir chemins absolus en relatifs
        perf_chart_rel = os.path.basename(perf_chart) if perf_chart else ''
        threat_chart_rel = os.path.basename(threat_chart) if threat_chart else ''
        timeline_chart_rel = os.path.basename(timeline_chart) if timeline_chart else ''
        
        html = f"""
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport d'Analyse - Cybersécurité</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            color: #333;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 15px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            overflow: hidden;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            text-align: center;
        }}
        .header h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        .header p {{ opacity: 0.9; font-size: 1.1em; }}
        .content {{ padding: 40px; }}
        .section {{
            margin-bottom: 40px;
            padding: 30px;
            background: #f8f9fa;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.05);
        }}
        .section h2 {{
            color: #667eea;
            margin-bottom: 20px;
            font-size: 1.8em;
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
        }}
        .metrics {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }}
        .metric {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
            box-shadow: 0 2px 10px rgba(0,0,0,0.05);
            border-left: 4px solid #667eea;
        }}
        .metric-value {{
            font-size: 2.5em;
            font-weight: bold;
            color: #667eea;
            margin: 10px 0;
        }}
        .metric-label {{
            color: #666;
            font-size: 0.9em;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        .chart-container {{
            margin: 30px 0;
            text-align: center;
            background: white;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.05);
        }}
        .chart-container img {{
            max-width: 100%;
            height: auto;
            border-radius: 5px;
        }}
        .recommendations {{
            display: flex;
            flex-direction: column;
            gap: 15px;
        }}
        .recommendation {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            border-left: 5px solid;
            box-shadow: 0 2px 10px rgba(0,0,0,0.05);
        }}
        .recommendation.CRITICAL {{ border-left-color: #dc3545; }}
        .recommendation.HIGH {{ border-left-color: #fd7e14; }}
        .recommendation.MEDIUM {{ border-left-color: #ffc107; }}
        .recommendation.LOW {{ border-left-color: #28a745; }}
        .recommendation h3 {{
            margin-bottom: 10px;
            color: #333;
        }}
        .priority-badge {{
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 0.8em;
            font-weight: bold;
            color: white;
            margin-right: 10px;
        }}
        .priority-badge.CRITICAL {{ background: #dc3545; }}
        .priority-badge.HIGH {{ background: #fd7e14; }}
        .priority-badge.MEDIUM {{ background: #ffc107; }}
        .priority-badge.LOW {{ background: #28a745; }}
        .pattern-list {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            margin: 15px 0;
        }}
        .pattern-item {{
            padding: 10px;
            border-bottom: 1px solid #eee;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .pattern-item:last-child {{ border-bottom: none; }}
        .pattern-name {{ font-weight: bold; color: #667eea; }}
        .pattern-count {{
            background: #667eea;
            color: white;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
        }}
        .footer {{
            background: #f8f9fa;
            padding: 30px;
            text-align: center;
            color: #666;
            border-top: 2px solid #eee;
        }}
        .timestamp {{
            font-size: 0.9em;
            color: #999;
            margin-top: 10px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📊 Rapport d'Analyse de Sécurité</h1>
            <p>Analyse Complète du Système Antivirus + Firewall</p>
            <div class="timestamp">Généré le {datetime.now().strftime('%d/%m/%Y à %H:%M:%S')}</div>
        </div>
        
        <div class="content">
            <!-- Section Performance -->
            <div class="section">
                <h2>⚡ Performance du Système</h2>
                <div class="metrics">
                    <div class="metric">
                        <div class="metric-label">Total Scans</div>
                        <div class="metric-value">{perf_data.get('total_scans', 0)}</div>
                    </div>
                    <div class="metric">
                        <div class="metric-label">Fichiers Scannés</div>
                        <div class="metric-value">{perf_data.get('total_files_scanned', 0)}</div>
                    </div>
                    <div class="metric">
                        <div class="metric-label">Vitesse Moyenne</div>
                        <div class="metric-value">{perf_data.get('average_speed', 0):.1f}</div>
                        <div class="metric-label">fichiers/s</div>
                    </div>
                    <div class="metric">
                        <div class="metric-label">Menaces Détectées</div>
                        <div class="metric-value" style="color: #dc3545;">{perf_data.get('total_threats_detected', 0)}</div>
                    </div>
                    <div class="metric">
                        <div class="metric-label">Temps Moyen Scan</div>
                        <div class="metric-value">{perf_data.get('average_scan_time', 0):.2f}s</div>
                    </div>
                    <div class="metric">
                        <div class="metric-label">Taux Détection</div>
                        <div class="metric-value">{perf_data.get('detection_rate', 0):.2f}%</div>
                    </div>
                </div>
                
                {f'<div class="chart-container"><img src="{perf_chart_rel}" alt="Performance Chart"></div>' if perf_chart else ''}
            </div>
            
            <!-- Section Patterns Malware -->
            <div class="section">
                <h2>🦠 Analyse des Patterns de Malware</h2>
                
                <div class="metrics">
                    <div class="metric">
                        <div class="metric-label">Malwares Confirmés</div>
                        <div class="metric-value" style="color: #dc3545;">{malware_patterns.get('total_malware_detected', 0)}</div>
                    </div>
                    <div class="metric">
                        <div class="metric-label">Fichiers Suspects</div>
                        <div class="metric-value" style="color: #ffc107;">{malware_patterns.get('total_suspicious', 0)}</div>
                    </div>
                </div>
                
                <h3 style="margin-top: 30px; color: #667eea;">Top Types de Malware Détectés</h3>
                <div class="pattern-list">
                    {''.join([f'<div class="pattern-item"><span class="pattern-name">{name}</span><span class="pattern-count">{count}</span></div>' 
                             for name, count in malware_patterns.get('malware_types', {}).items()][:10]) 
                     or '<div class="pattern-item">Aucun malware détecté</div>'}
                </div>
                
                <h3 style="margin-top: 30px; color: #667eea;">Extensions Infectées</h3>
                <div class="pattern-list">
                    {''.join([f'<div class="pattern-item"><span class="pattern-name">{ext}</span><span class="pattern-count">{count}</span></div>' 
                             for ext, count in malware_patterns.get('infection_by_extension', {}).items()][:10])
                     or '<div class="pattern-item">Aucune extension infectée</div>'}
                </div>
                
                {f'<div class="chart-container"><img src="{threat_chart_rel}" alt="Threat Distribution"></div>' if threat_chart else ''}
                {f'<div class="chart-container"><img src="{timeline_chart_rel}" alt="Detection Timeline"></div>' if timeline_chart else ''}
            </div>
            
            <!-- Section Recommandations -->
            <div class="section">
                <h2>💡 Recommandations de Sécurité</h2>
                <div class="recommendations">
                    {''.join([f'''
                    <div class="recommendation {rec['priority']}">
                        <div>
                            <span class="priority-badge {rec['priority']}">{rec['priority']}</span>
                            <span style="color: #999; font-size: 0.9em;">{rec['category']}</span>
                        </div>
                        <h3>{rec['title']}</h3>
                        <p style="margin: 10px 0; color: #666;">{rec['description']}</p>
                        <p style="font-size: 0.9em; color: #28a745;"><strong>Impact:</strong> {rec['impact']}</p>
                    </div>
                    ''' for rec in recommendations]) or '<p>Aucune recommandation particulière. Système fonctionnel.</p>'}
                </div>
            </div>
        </div>
        
        <div class="footer">
            <p><strong>CyberSec Antivirus + Firewall</strong> - Projet Académique 3GLD</p>
            <p style="margin-top: 10px; font-size: 0.9em;">Rapport généré automatiquement par le module d'analyse</p>
        </div>
    </div>
</body>
</html>
"""
        return html
    
    def _save_analytics_data(self) -> None:
        """Sauvegarde les données d'analyse"""
        data_file = os.path.join(self.output_dir, 'scan_history.json')
        
        with open(data_file, 'w', encoding='utf-8') as f:
            json.dump(self.scan_data, f, indent=2, ensure_ascii=False)
    
    def _load_analytics_data(self) -> None:
        """Charge les données d'analyse sauvegardées"""
        data_file = os.path.join(self.output_dir, 'scan_history.json')
        
        if os.path.exists(data_file):
            try:
                with open(data_file, 'r', encoding='utf-8') as f:
                    self.scan_data = json.load(f)
                print(f"📂 Chargé {len(self.scan_data)} scans depuis l'historique")
            except Exception as e:
                print(f"⚠️ Erreur chargement historique: {e}")
                self.scan_data = []
