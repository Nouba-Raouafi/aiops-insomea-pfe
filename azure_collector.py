import msal
import requests
import json

# ─── CONFIGURATION ────────────────────────────────────────────────
TENANT_ID   = "efca227f-fc70-4c52-bade-e36ada2a3a40"
CLIENT_ID   = "e591a39a-6c1f-40fa-997a-14b9f0483a89"

# ─── AUTHENTIFICATION ─────────────────────────────────────────────
app = msal.PublicClientApplication(
    CLIENT_ID,
    authority=f"https://login.microsoftonline.com/{TENANT_ID}"
)

flow = app.initiate_device_flow(
    scopes=["AuditLog.Read.All", "Directory.Read.All"]
)
print("\n" + "="*60)
print(flow["message"])
print("="*60 + "\n")

result = app.acquire_token_by_device_flow(flow)

if "access_token" not in result:
    print(f"Error: {result.get('error_description')}")
    exit()

token = result["access_token"]
print("✅ Authenticated successfully!\n")

# ─── RÉCUPÈRE LES SIGN-IN LOGS ────────────────────────────────────
url = "https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=10"
headers = {"Authorization": f"Bearer {token}"}
response = requests.get(url, headers=headers)
data = response.json()

print(json.dumps(data, indent=2))