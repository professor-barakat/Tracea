// Attack paths from an incident's entities to crown jewels (BE-27).
// Same semantics as packages/domain/src/graph/paths.ts (the reference implementation the API falls back to).
// Params: $tenant, $sources (node ids), $classes (e.g. ['OBSERVED','INFERRED']), $at (ISO time), $maxPaths (≤ 50)
// The zone+vulnerability EXPLOIT hop is only computed by the in-memory engine; in Cypher it is the separate
// what-if query below.
MATCH (s) WHERE s.tenant_id = $tenant AND s.id IN $sources
MATCH p = (s)-[rels:ADMIN_TO|AUTHENTICATED_TO|LOGGED_ON_TO|MEMBER_OF|HAS_SESSION|CONNECTED_TO*1..6]->(t)
WHERE t.tenant_id = $tenant
  AND NOT t.id IN $sources
  AND ((t:Asset AND (t.criticality = 'critical' OR t.role = 'domain_controller')) OR (t:Identity AND t.privileged = true))
  AND all(r IN rels WHERE r.tenant_id = $tenant AND r.evidence_class IN $classes
          AND (r.valid_until IS NULL OR r.valid_until > $at))
  // attacker moves only: identity→asset/group, group→asset/group, asset→identity (session), asset→asset (connection)
  AND all(i IN range(0, size(rels) - 1) WHERE
        (nodes(p)[i]:Identity AND type(rels[i]) IN ['ADMIN_TO','AUTHENTICATED_TO','LOGGED_ON_TO','MEMBER_OF'])
     OR (nodes(p)[i]:Group AND type(rels[i]) IN ['ADMIN_TO','MEMBER_OF'])
     OR (nodes(p)[i]:Asset AND (type(rels[i]) = 'HAS_SESSION' OR (type(rels[i]) = 'CONNECTED_TO' AND nodes(p)[i+1]:Asset))))
  AND all(i IN range(0, size(nodes(p)) - 2) WHERE NOT nodes(p)[i] IN nodes(p)[i+1..])
WITH p, rels,
     reduce(s = 1.0, r IN rels | s * coalesce(r.confidence, 1.0) *
        CASE r.evidence_class WHEN 'OBSERVED' THEN 1.0 WHEN 'INFERRED' THEN 0.85 WHEN 'POTENTIAL' THEN 0.6 ELSE 0.3 END) AS score,
     reduce(w = 3, r IN rels | CASE
        WHEN r.evidence_class = 'UNKNOWN' THEN 0
        WHEN r.evidence_class = 'POTENTIAL' AND w > 1 THEN 1
        WHEN r.evidence_class = 'INFERRED' AND w > 2 THEN 2 ELSE w END) AS weakest
RETURN [n IN nodes(p) | n.id] AS nodes,
       [r IN rels | {type: type(r), class: r.evidence_class, confidence: r.confidence, derivation: r.derivation}] AS hops,
       ['UNKNOWN','POTENTIAL','INFERRED','OBSERVED'][weakest] AS weakest_class,
       score
ORDER BY score DESC, size(rels) ASC
LIMIT $maxPaths;
