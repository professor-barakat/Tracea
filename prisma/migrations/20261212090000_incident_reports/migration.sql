-- Incident reports (PDF), one row per generated report.
CREATE TABLE "incident_reports" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "trigger" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "sha256" TEXT NOT NULL,
    "size_bytes" INTEGER NOT NULL,
    "pages" INTEGER NOT NULL,
    "content" BYTEA NOT NULL,
    "created_by" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "incident_reports_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "incident_reports_tenant_id_incident_id_created_at_idx" ON "incident_reports"("tenant_id", "incident_id", "created_at");

ALTER TABLE "incident_reports" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON "incident_reports" TO tracea_app;
CREATE POLICY tenant_isolation ON "incident_reports" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());
