// Blast radius: assets and identities reachable from what the attacker holds (BE-28).
// Params: $tenant, $sources, $classes, $at. Shortest path per reached node; depth ≤ 6.
MATCH (s) WHERE s.tenant_id = $tenant AND s.id IN $sources
MATCH p = shortestPath((s)-[rels:ADMIN_TO|AUTHENTICATED_TO|LOGGED_ON_TO|MEMBER_OF|HAS_SESSION|CONNECTED_TO*1..6]->(t))
WHERE t.tenant_id = $tenant AND (t:Asset OR t:Identity) AND NOT t.id IN $sources
  AND all(r IN rels WHERE r.tenant_id = $tenant AND r.evidence_class IN $classes
          AND (r.valid_until IS NULL OR r.valid_until > $at))
WITH t, min(size(rels)) AS hops
RETURN t.id AS id, labels(t)[0] AS label, hops,
       ((t:Asset AND (t.criticality = 'critical' OR t.role = 'domain_controller')) OR (t:Identity AND t.privileged = true)) AS crown_jewel
ORDER BY crown_jewel DESC, hops ASC;
