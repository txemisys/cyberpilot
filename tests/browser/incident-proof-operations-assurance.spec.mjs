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

    const mutationAttempt = await page.request.post(api +
      "/incident-integrations/assurance-bundle", {
      data: { operation: "WIPE" },
    });
    expect(mutationAttempt.status()).toBe(405);
  });
