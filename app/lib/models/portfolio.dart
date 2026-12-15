// Portfolio view: several reports (one per app) aggregated for a leadership
// dashboard. Pure functions over AssureReport, held in memory only.

import 'report.dart';

class PortfolioRootCause {
  PortfolioRootCause(this.id, this.title);
  final String id;
  final String title;
  final Set<String> apps = {};
  int findings = 0;
  int proven = 0;
  double effortDays = 0;
  String worst = 'info';
}

class VerifyNext {
  VerifyNext(this.report, this.finding);
  final AssureReport report;
  final Finding finding;
}

class Portfolio {
  Portfolio(List<AssureReport> reports)
      : reports = _latestPerApp(reports)
          ..sort((a, b) {
            final s = a.score.compareTo(b.score);
            return s != 0 ? s : a.name.compareTo(b.name);
          });

  /// Worst score first. If two files are the same app, the newest wins.
  final List<AssureReport> reports;

  int get apps => reports.length;

  double get averageScore => reports.isEmpty
      ? 0
      : reports.map((r) => r.score).reduce((a, b) => a + b) / reports.length;

  Map<String, int> get counts => {
        for (final s in severities)
          s: reports.fold(0, (n, r) => n + (r.counts[s] ?? 0))
      };

  Map<String, int> get grades {
    final m = <String, int>{};
    for (final r in reports) {
      m[r.grade] = (m[r.grade] ?? 0) + 1;
    }
    return m;
  }

  /// Proven Critical/High: the only findings that block shipping.
  int get provenSevere => counts['critical']! + counts['high']!;

  /// Capped findings whose analyzer proposed Critical/High: confirm these next.
  List<VerifyNext> get verifyNext => [
        for (final r in reports)
          for (final f in r.findings)
            if (f.proposedSeverity == 'critical' ||
                f.proposedSeverity == 'high')
              VerifyNext(r, f)
      ]..sort((a, b) {
          final s = severities
              .indexOf(a.finding.proposedSeverity!)
              .compareTo(severities.indexOf(b.finding.proposedSeverity!));
          return s != 0
              ? s
              : a.finding.proofRank.compareTo(b.finding.proofRank);
        });

  /// Root causes merged across apps: most widespread first.
  List<PortfolioRootCause> get rootCauses {
    final m = <String, PortfolioRootCause>{};
    for (final r in reports) {
      for (final rc in r.rootCauses) {
        final p =
            m.putIfAbsent(rc.id, () => PortfolioRootCause(rc.id, rc.title));
        p.apps.add(r.name);
        p.findings += rc.findingIds.length;
        p.proven += rc.proven;
        p.effortDays += rc.effortDays;
        if (severities.indexOf(rc.worst) < severities.indexOf(p.worst)) {
          p.worst = rc.worst;
        }
      }
    }
    return m.values.toList()
      ..sort((a, b) {
        final s = b.apps.length.compareTo(a.apps.length);
        return s != 0 ? s : b.findings.compareTo(a.findings);
      });
  }

  /// Governance gap ids in first-seen order, with their titles.
  List<(String, String)> get gapIds {
    final seen = <String, String>{};
    for (final r in reports) {
      for (final g in r.gaps) {
        seen.putIfAbsent(
            g['id'].toString(), () => g['title']?.toString() ?? '');
      }
    }
    return [for (final e in seen.entries) (e.key, e.value)];
  }

  /// true = control present, false = missing, null = not assessed.
  bool? gapPresent(AssureReport r, String id) {
    for (final g in r.gaps) {
      if (g['id'].toString() == id) return g['present'] == true;
    }
    return null;
  }

  static List<AssureReport> _latestPerApp(List<AssureReport> rs) {
    final m = <String, AssureReport>{};
    for (final r in rs) {
      final prev = m[r.name];
      if (prev == null || r.assessedAt.compareTo(prev.assessedAt) > 0) {
        m[r.name] = r;
      }
    }
    return m.values.toList();
  }
}

String gradeForScore(num s) => s >= 90
    ? 'A'
    : s >= 80
        ? 'B'
        : s >= 68
            ? 'C'
            : s >= 50
                ? 'D'
                : 'F';
