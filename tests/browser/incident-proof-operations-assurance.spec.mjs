import { test, expect } from "@playwright/test";

test("provider proof register, unified operations and unsigned assurance export",
  async ({ page }) => {
    const stamp = Date.now().toString(36);
    await page.goto("/login");
    await page.getByLabel("Name").fill("Provider Proof Lab");
    await page.getByLabel("Email").fill(
      "proof-" + stamp + "@cyberpilot.local");
    await page.getByLabel("Password").fill("AssuranceLab2026!");
    await page.getByRole("button", {
      name: "Create Lab account",
    }).click();
    await expect(page.getByRole("heading", {
      name: "Security workspace",
    })).toBeVisible({ timeout: 30000 });
    await page.getByRole("link", {
      name: "Create an organization",
    }).click();
    await page.getByLabel("Organization name").fill(
      "Assurance Browser " + stamp);
    await page.getByRole("button", {
      name: "Create organization",
    }).click();
    await expect(page).toHaveURL(/\/organizations\/[^/]+\/?$/,
      { timeout: 30000 });
    const root = new URL(page.url()).pathname.replace(/\/$/, "");
    await page.goto(root + "/guided-incidents");
    await page.getByRole("textbox", { name: "Título" })
      .fill("Evidence review " + stamp);
    await page.getByRole("textbox", {
      name: /Referencia de afectación/,
    }).fill("principal-" + stamp);
    await page.getByRole("button", {
      name: "Crear caso offline",
    }).click();
    await expect(page.getByRole("status"))
      .toContainText("no se ejecutó ninguna acción en el proveedor");
    const api = root.replace("/organizations/", "/api/organizations/");
    const listed = await page.request.get(api + "/guided-incidents");
    expect(listed.ok()).toBeTruthy();
    const body = await listed.json();
    const incident = body.data.cases.find(x =>
      x.title === "Evidence review " + stamp);
    expect(incident?.id).toBeTruthy();

    await page.goto(root + "/incident-provider-proof");
    await expect(page.getByRole("heading", {
      name: "Revisión independiente de evidencias de remediación",
    })).toBeVisible();
    await page.getByLabel("Identificador del incidente").fill(incident.id);
    await page.getByRole("button", {
      name: "Crear registro de verificación",
    }).click();
    await expect(page.getByRole("status")).toContainText(
      "Cambio persistido y conciliado", { timeout: 30000 });
    await expect(page.getByRole("heading", {
      name: /Revisión de pruebas · proof-/,
    })).toBeVisible();
    await expect(page.getByText(
      "Pruebas pendientes:", { exact: false,
    })).toBeVisible();
    await page.reload();
    await page.getByLabel("Identificador del incidente").fill(incident.id);
    await page.getByRole("button", {
      name: "Consultar registros",
    }).click();
    await expect(page.getByRole("button", {
      name: /proof-.*revisión 1/,
    })).toBeVisible({ timeout: 30000 });

    await page.goto(root + "/incident-operations-center");
    await expect(page.getByRole("heading", {
      name: "Centro de operaciones de incidentes",
    })).toBeVisible();
    await page.getByLabel("Identificador del incidente").fill(incident.id);
    await page.getByRole("button", {
      name: "Consultar operaciones",
    }).click();
    await expect(page.getByRole("heading", {
      name: "Situación operativa",
    })).toBeVisible({ timeout: 30000 });
    await expect(page.getByText(
      "Afirmaciones de proveedor no revisadas",
    )).toBeVisible();
    await expect(page.getByText(
      "Huella de esta lectura:", { exact: false,
    })).toBeVisible();

    await page.goto(root + "/incident-assurance-bundle");
    await expect(page.getByRole("heading", {
      name: "Manifiesto de auditoría del incidente",
    })).toBeVisible();
    await page.getByLabel("Identificador del incidente").fill(incident.id);
    await page.getByRole("button", {
      name: "Generar manifiesto",
    }).click();
    await expect(page.getByRole("heading", {
      name: "Resumen de consistencia local",
    })).toBeVisible({ timeout: 30000 });
    await expect(page.getByText(
      "Firma digital:", { exact: false,
    }).locator("..")).toContainText("no disponible");
    await expect(page.getByText(
      "Raíz Merkle:", { exact: false,
    })).toBeVisible();

    const exportReq = await page.request.get(api +
      "/incident-integrations/assurance-bundle?incidentId=" +
      encodeURIComponent(incident.id) +
      "&format=json&privacy=PSEUDONYMIZED");
    expect(exportReq.ok()).toBeTruthy();
    expect(exportReq.headers()["x-assurance-signature"]).toBe("unsigned");
    const manifest = await exportReq.json();
    expect(manifest.independentProviderProof).toBe(false);
    expect(manifest.signatureVerified).toBe(false);
    expect(manifest.externalActions).toBe(0);
    expect(manifest.sources.length).toBeGreaterThan(0);

    // Round-trip through the actual authenticated API and persisted receipts.
    const importUrl = api + "/incident-integrations/assurance-import?incidentId=" +
      encodeURIComponent(incident.id);
    const attempt = importUrl + "&attemptId=receipt-" + stamp;
    const first = await page.request.post(attempt, { data: manifest });
    expect(first.status()).toBe(201);
    const imported = await first.json();
    expect(imported.receipt.result.status).not.toBe("REJECTED");
    expect(imported.receipt.attestation.status).toBe("UNSIGNED");
    expect(imported.receipt.providerEffectsVerified).toBe(false);
    expect(imported.replayed).toBe(false);
    const retry = await page.request.post(attempt, { data: manifest });
    expect(retry.status()).toBe(200);
    expect((await retry.json()).receipt.digest).toBe(imported.receipt.digest);
    const tampered = { ...manifest, merkleRoot: "0".repeat(64) };
    const conflict = await page.request.post(attempt, { data: tampered });
    expect(conflict.status()).toBe(409);
    const bad = await page.request.post(importUrl + "&attemptId=tamper-" + stamp,
      { data: tampered });
    expect(bad.status()).toBe(201);
    expect((await bad.json()).receipt.result.status).toBe("REJECTED");
    const receipts = await page.request.get(importUrl);
    expect(receipts.ok()).toBeTruthy();
    expect((await receipts.json()).receipts.map(x => x.attemptId))
      .toEqual(expect.arrayContaining(["receipt-" + stamp, "tamper-" + stamp]));

    const access = await page.request.get(api + "/incident-integrations/access-review?incidentId=" + encodeURIComponent(incident.id));
    expect(access.ok()).toBeTruthy();
    const accessData = await access.json();
    expect(accessData.capabilities).toHaveLength(21);
    expect(accessData.incident.rawEvidenceIncluded).toBe(false);
    expect(JSON.stringify(accessData)).not.toContain("principal-" + stamp);
    const custody = await page.request.get(api + "/incident-integrations/custody-review?incidentId=" + encodeURIComponent(incident.id));
    expect(custody.ok()).toBeTruthy();
    const custodyReport = await custody.json();
    expect(custodyReport.evaluated).toBe(2);
    expect(custodyReport.counts.REJECTED).toBe(1);
    expect(custodyReport.rows.find(r => r.attemptId === "receipt-" + stamp).inventoryMatches).toBe(true);
    expect(custodyReport.providerEffectsVerified).toBe(false);

    // Recovery continuity: real persisted transitions, no managed-provider claims.
    const recoveryUrl = api + "/incident-integrations/recovery-drill?incidentId=" +
      encodeURIComponent(incident.id) + "&drillId=drill-" + stamp;
    const create = { operation: "CREATE", commandId: "plan-" + stamp,
      objective: { tier: "STANDARD", rpoMinutes: 60, rtoMinutes: 120 },
      environment: "CI_SIMULATED" };
    const planned = await page.request.post(recoveryUrl, { data: create });
    expect(planned.status()).toBe(201);
    const plan = await planned.json();
    expect(plan.snapshot.state).toBe("PLANNED");
    const planRetry = await page.request.post(recoveryUrl, { data: create });
    expect(planRetry.status()).toBe(200);
    expect((await planRetry.json()).replayed).toBe(true);
    const reference = { source: "CI_LOG", referenceDigest: "a".repeat(64),
      observedAt: plan.snapshot.createdAt };
    const start = { operation: "MUTATE", commandId: "start-" + stamp, expectedRevision: 1,
      action: { kind: "START", backupAt: plan.snapshot.createdAt,
        disruptionAt: plan.snapshot.createdAt, backupEvidence: reference, startEvidence: reference } };
    const started = await page.request.post(recoveryUrl, { data: start });
    expect(started.ok()).toBeTruthy();
    const startedDrill = await started.json();
    expect(startedDrill.snapshot.state).toBe("RUNNING");
    const stale = await page.request.post(recoveryUrl, { data: { ...start, commandId: "stale-" + stamp } });
    expect(stale.status()).toBe(409);
    const complete = await page.request.post(recoveryUrl, { data: {
      operation: "MUTATE", commandId: "complete-" + stamp, expectedRevision: 2,
      action: { kind: "COMPLETE", completionEvidence: { ...reference, observedAt: startedDrill.snapshot.startedAt } },
    } });
    expect(complete.ok()).toBeTruthy();
    expect((await complete.json()).snapshot.state).toBe("COMPLETED");
    const recovered = await page.request.get(recoveryUrl);
    expect(recovered.ok()).toBeTruthy();
    const exported = await recovered.json();
    expect(exported.events).toHaveLength(3);
    expect(exported.snapshot.revision).toBe(3);
    expect(exported.managedRecoveryVerified).toBe(false);
    expect(exported.providerWrites).toBe(0);
    expect(exported.metrics.rto.status).toBe("MET");
    expect(exported.timing.completionSourceUsable).toBe(true);
    const readinessResponse = await page.request.get(api + "/incident-integrations/recovery-readiness?incidentId=" + encodeURIComponent(incident.id));
    expect(readinessResponse.ok()).toBeTruthy();
    const readiness = await readinessResponse.json();
    expect(readiness.evaluated).toBe(1);
    expect(readiness.rows[0].status).toBe("REVIEW_REQUIRED");
    expect(readiness.allCiTiersReviewed).toBe(false);
    expect(readiness.managedRecoveryVerified).toBe(false);
    const selfReview = await page.request.post(recoveryUrl, { data: {
      operation: "MUTATE", commandId: "review-" + stamp, expectedRevision: 3,
      action: { kind: "REVIEW", decision: "ACCEPT", note: "Attempted operator self review",
        expectedObservationDigest: exported.observationDigest },
    } });
    expect((await selfReview.json()).code).toBe("RECOVERY_INDEPENDENT_REVIEW_REQUIRED");
    const unchanged = await page.request.get(recoveryUrl);
    expect((await unchanged.json()).digest).toBe(exported.digest);

    const indexUrl = api + "/incident-integrations/recovery-drill?incidentId=" +
      encodeURIComponent(incident.id);
    const index = await page.request.get(indexUrl);
    expect(index.ok()).toBeTruthy();
    const list = await index.json();
    expect(list.drills).toHaveLength(1);
    expect(list.drills[0].id).toBe("drill-" + stamp);
    expect(list.drills[0].state).toBe("COMPLETED");
    expect(list.drills[0].digest).toBe(exported.digest);
    expect(list.nextOffset).toBeNull();
    await page.goto(root + "/incident-recovery-drill");
    await page.getByLabel("Incidente de recuperación").fill(incident.id);
    await page.getByRole("button", { name: "Buscar expedientes del incidente" }).click();
    await page.getByRole("button", { name: "drill-" + stamp, exact: true }).click();
    await expect(page.getByRole("heading", { name: "Estado: COMPLETED" })).toBeVisible();

    const mutationAttempt = await page.request.post(api +
      "/incident-integrations/assurance-bundle", {
      data: { operation: "WIPE" },
    });
    expect(mutationAttempt.status()).toBe(405);
    const commandUrl = api + "/guided-incidents";
    const invalid = await page.request.post(commandUrl, { data: {
      operation: "UPDATE", incidentId: incident.id, expectedRevision: incident.revision,
      kind: "COMMENT", reason: { injected: true },
    } });
    expect(invalid.status()).toBe(400);
    expect((await invalid.json()).code).toBe("INCIDENT_REASON_INVALID");
    const afterInvalid = await page.request.get(commandUrl);
    const current = (await afterInvalid.json()).data.cases.find(x => x.id === incident.id);
    expect(current.revision).toBe(incident.revision);

    // Bounded release permissions: verified source, separate reviewer, one-use scope.
    const releaseUrl = api + "/incident-integrations/operational-release";
    const selection = { kind: "CUSTODY_REVIEW", attemptId: "receipt-" + stamp };
    const previewResponse = await page.request.post(releaseUrl, { data: {
      operation: "PREVIEW", incidentId: incident.id, selection,
    } });
    expect(previewResponse.ok()).toBeTruthy();
    const releasePreview = await previewResponse.json();
    expect(releasePreview.scope.source.sourceRevision).toBe(incident.revision);
    expect(releasePreview.scope.source.signatureStatus).toBe("UNSIGNED");
    expect(releasePreview.scope.source.trustCurrent).toBe(true);
    expect(releasePreview.blockers).toEqual([]);
    expect(releasePreview.scope.source.reconciliationStatus).toBe("MATCH");
    const reconciliationUrl = api + "/incident-integrations/assurance-reconciliation?" + new URLSearchParams({
      incidentId: incident.id, attemptId: "receipt-" + stamp,
    });
    const reconciled = await page.request.get(reconciliationUrl);
    expect(reconciled.ok()).toBeTruthy();
    expect((await reconciled.json()).reconciliation.status).toBe("MATCH");
    const releaseInput = { operation: "REQUEST", incidentId: incident.id, releaseId: "release-" + stamp,
      commandId: "release-request-" + stamp, selection, scopeDigest: releasePreview.scopeDigest,
      reason: "Reconcile the imported local assurance record", lifetimeMinutes: 30 };
    const releaseCreated = await page.request.post(releaseUrl, { data: releaseInput });
    expect(releaseCreated.status()).toBe(201);
    const gate = await releaseCreated.json();
    expect(gate.snapshot.state).toBe("REQUESTED");
    expect(gate.availability.canApprove).toBe(false);
    const retriedRelease = await page.request.post(releaseUrl, { data: releaseInput });
    expect(retriedRelease.status()).toBe(200);
    expect((await retriedRelease.json()).replayed).toBe(true);
    const attemptedApproval = await page.request.post(releaseUrl, { data: {
      operation: "MUTATE", incidentId: incident.id, releaseId: gate.snapshot.id,
      commandId: "release-approve-" + stamp, expectedRevision: 1,
      command: { kind: "APPROVE", scopeDigest: gate.snapshot.scopeDigest, note: "Attempt to approve own request" },
    } });
    expect(attemptedApproval.status()).toBe(403);
    expect((await attemptedApproval.json()).code).toBe("INCIDENT_RELEASE_INDEPENDENT_REVIEW_DENIED");
    await page.goto(root + "/incident-operational-release?incidentId=" + encodeURIComponent(incident.id));
    await page.getByRole("button", { name: "Consultar autorizaciones" }).click();
    await page.getByRole("button", { name: gate.snapshot.id + " (propia)", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Autorización: REQUESTED" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Aprobar independientemente" })).toBeDisabled();
    const extraProof = await page.request.post(api + "/incident-integrations/provider-proof", { data: {
      operation: "CREATE", recordId: "proof-extra-" + stamp, commandId: "proof-extra-command-" + stamp,
      incidentId: incident.id,
    } });
    expect(extraProof.ok()).toBeTruthy();
    const reconciledAfter = await page.request.get(reconciliationUrl);
    expect(reconciledAfter.ok()).toBeTruthy();
    const comparison = await reconciledAfter.json();
    expect(comparison.incidentMatches).toBe(true);
    expect(comparison.reconciliation.status).toBe("DRIFT");
    expect(comparison.reconciliation.counts.ADDED).toBe(1);
    const changed = await page.request.post(commandUrl, { data: {
      operation: "UPDATE", incidentId: incident.id, expectedRevision: incident.revision,
      kind: "COMMENT", reason: "A new incident revision makes the previous release stale",
    } });
    expect(changed.ok()).toBeTruthy();
    const releaseAfterChange = await page.request.get(releaseUrl + "?" + new URLSearchParams({
      incidentId: incident.id, releaseId: gate.snapshot.id,
    }));
    expect(releaseAfterChange.ok()).toBeTruthy();
    expect((await releaseAfterChange.json()).availability.stale).toBe(true);
    const revoked = await page.request.post(releaseUrl, { data: {
      operation: "MUTATE", incidentId: incident.id, releaseId: gate.snapshot.id,
      commandId: "release-revoke-" + stamp, expectedRevision: 1,
      command: { kind: "REVOKE", note: "Withdraw obsolete release after incident update" },
    } });
    expect(revoked.ok()).toBeTruthy();
    expect((await revoked.json()).snapshot.state).toBe("REVOKED");


  });

