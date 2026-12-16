// Dart mirror of the scanner's report schema `nivi-assure/report@1`
// (scanner/code_assure/model.py; docs/ARCHITECTURE.md). Parsing is lenient:
// a missing optional section just hides its tab.

const severities = ['critical', 'high', 'medium', 'low', 'info'];

/// Reader buckets, in display order (scanner/code_assure/context.py).
const categories = {
  'trust': 'Trust',
  'access': 'Access',
  'secrets': 'Secrets',
  'supply_chain': 'Supply chain',
  'pipeline': 'Pipeline',
  'ai_agents': 'AI agents',
  'business_logic': 'Business logic',
  'resilience': 'Resilience',
  'governance': 'Governance',
};

const categoryHelp = {
  'trust': 'Untrusted input reaching code, queries, shells or models.',
  'access': 'Who can read or change what: authorization, sessions, CORS.',
  'secrets':
      'Keys, tokens and passwords: where they live and who can see them.',
  'supply_chain': 'The code you depend on: packages, actions, images.',
  'pipeline': 'CI/CD and deploy: permissions, approvals, provenance.',
  'ai_agents': 'AI agents: tool privileges, approval, sandboxing, MCP.',
  'business_logic': 'Payments, refunds, entitlements and webhooks.',
  'resilience': 'Fail-open errors, configuration, limits and cost.',
  'governance': 'Process and evidence: reviews, response, inventory.',
};

class AssureReport {
  AssureReport(this.raw);

  final Map<String, dynamic> raw;

  static AssureReport parse(Map<String, dynamic> json) {
    if (json['schema'] != 'nivi-assure/report@1') {
      throw const FormatException(
          'Not a Nivi Assure report (expected schema nivi-assure/report@1).');
    }
    return AssureReport(json);
  }

  Map<String, dynamic> get app => _map(raw['app']);
  String get name => app['name']?.toString() ?? 'Unnamed app';
  String? get commit => app['commit']?.toString();
  List<String> get stack => _strings(app['stack']);
  String get assessedAt => raw['assessed_at']?.toString() ?? '';
  String get grade => raw['grade']?.toString() ?? '?';
  int get score => (raw['score'] as num?)?.toInt() ?? 0;
  List<String> get gradeDrivers => _strings(raw['grade_drivers']);
  List<String> get layers => _strings(_map(raw['engine'])['layers']);
  String get engineVersion => _map(raw['engine'])['version']?.toString() ?? '';

  Map<String, dynamic> get verdict => _map(raw['verdict']);
  bool get ship => verdict['ship'] == true;
  String get headline => verdict['headline']?.toString() ?? '';
  List<String> get decisions => _strings(verdict['decisions']);
  Map<String, dynamic> get pathToB => _map(verdict['path_to_b']);

  Map<String, int> get counts => {
        for (final s in severities)
          s: ((_map(raw['counts'])[s]) as num?)?.toInt() ?? 0
      };

  List<Finding> get findings =>
      _list(raw['findings']).map((e) => Finding(_map(e))).toList();
  Finding? finding(String id) {
    for (final f in findings) {
      if (f.id == id) return f;
    }
    return null;
  }

  List<RootCause> get rootCauses =>
      _list(raw['root_causes']).map((e) => RootCause(_map(e))).toList();
  List<Map<String, dynamic>> get gaps => _list(raw['gaps']).map(_map).toList();
  List<String> get strengths => _strings(raw['strengths']);

  /// Focused scores over one area (e.g. Pipeline). They explain part of the
  /// grade; they are not added to it. Absent in reports before v0.2.
  List<SubScore> get subscores =>
      _list(raw['subscores']).map((e) => SubScore(_map(e))).toList();
  Map<String, List<String>> get roadmap => {
        for (final k in ['30', '60', '90']) k: _strings(_map(raw['roadmap'])[k])
      };
  List<Map<String, dynamic>> get compliance =>
      _list(raw['compliance']).map(_map).toList();
  Map<String, dynamic> get coverage => _map(raw['coverage']);
  Map<String, dynamic>? get architecture =>
      raw['architecture'] == null ? null : _map(raw['architecture']);
  Map<String, dynamic>? get retest =>
      raw['retest'] == null ? null : _map(raw['retest']);

  /// The top business risks for the executive brief: worst first, proven first.
  List<Finding> get topRisks {
    final fs = findings.toList()
      ..sort((a, b) {
        final s = a.sevRank.compareTo(b.sevRank);
        if (s != 0) return s;
        return a.proofRank.compareTo(b.proofRank);
      });
    return fs.take(5).toList();
  }
}

class SubScore {
  SubScore(this.raw);
  final Map<String, dynamic> raw;
  String get id => raw['id']?.toString() ?? '';
  String get title => raw['title']?.toString() ?? id;
  String get explanation => raw['explanation']?.toString() ?? '';
  bool get applicable => raw['applicable'] == true;
  int? get score => (raw['score'] as num?)?.toInt();
  String? get grade => raw['grade']?.toString();
  List<String> get findingIds => _strings(raw['finding_ids']);
}

class Finding {
  Finding(this.m);
  final Map<String, dynamic> m;

  String get id => m['id']?.toString() ?? '';
  String get cls => m['class']?.toString() ?? '';
  String get title => m['title']?.toString() ?? '';
  String get severity => m['severity']?.toString() ?? 'info';
  String? get proposedSeverity => m['proposed_severity']?.toString();
  String get proof => m['proof']?.toString() ?? 'hypothesis';
  String get evidence => m['evidence']?.toString() ?? '';
  String get impact => m['impact']?.toString() ?? '';
  String get fix => m['fix']?.toString() ?? '';
  String get agentPrompt => m['agent_prompt']?.toString() ?? '';
  String get regressionTest => m['regression_test']?.toString() ?? '';
  String? get cwe => m['cwe']?.toString();
  String? get owasp => m['owasp']?.toString();
  String get rootCause => m['root_cause']?.toString() ?? '';
  double get effortDays => (m['effort_days'] as num?)?.toDouble() ?? 0;

  /// Reader bucket; reports before v0.3 have none.
  String get category => m['category']?.toString() ?? '';
  String get categoryLabel => categories[category] ?? 'Other';

  /// The GitHub issue tracking this finding (set by the ticketer): (repo, number, url).
  (String, int, String)? get ticket {
    final t = m['ticket'];
    if (t is! Map) return null;
    final repo = t['repo']?.toString() ?? '';
    final n = (t['number'] as num?)?.toInt();
    return repo.isEmpty || n == null
        ? null
        : (repo, n, t['url']?.toString() ?? '');
  }

  /// The flagged line number, if any.
  int? get line => (_map(m['location'])['line'] as num?)?.toInt();

  /// Up to 5 scrubbed lines either side of the finding: (first line number, lines).
  (int, List<String>)? get context {
    final c = _map(m['location'])['context'];
    if (c is! Map) return null;
    final lines = _strings(c['lines']);
    final start = (c['start'] as num?)?.toInt();
    return start == null || lines.isEmpty ? null : (start, lines);
  }

  String get location {
    final l = _map(m['location']);
    final file = l['file']?.toString() ?? '';
    final line = l['line'];
    final ep = l['endpoint'];
    return [
      if (ep != null) ep.toString(),
      if (file.isNotEmpty) line != null ? '$file:$line' : file,
    ].join(' · ');
  }

  int get sevRank => severities.indexOf(severity).clamp(0, 4);
  int get proofRank => const ['proven', 'likely', 'hypothesis'].indexOf(proof);
}

class RootCause {
  RootCause(this.m);
  final Map<String, dynamic> m;
  String get id => m['id']?.toString() ?? '';
  String get title => m['title']?.toString() ?? '';
  String get explanation => m['explanation']?.toString() ?? '';
  String get worst => m['worst_severity']?.toString() ?? 'info';
  List<String> get findingIds => _strings(m['finding_ids']);
  int get proven => (m['proven_count'] as num?)?.toInt() ?? 0;
  double get effortDays => (m['effort_days'] as num?)?.toDouble() ?? 0;
  List<String> get relatedGaps => _strings(m['related_gaps']);
}

Map<String, dynamic> _map(Object? o) =>
    o is Map ? o.map((k, v) => MapEntry(k.toString(), v)) : <String, dynamic>{};
List<Object?> _list(Object? o) => o is List ? o : const [];
List<String> _strings(Object? o) =>
    _list(o).map((e) => e?.toString() ?? '').toList();
