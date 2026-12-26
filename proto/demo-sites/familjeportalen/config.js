window.PORTAL = {
  name: "Familjeportalen",
  description: "Kontovalsflödet (förälder kan agera som barn)",
  clientId: "familjeportalen",
  color: "#1565c0",
  background: "#e3f0fc",
  keycloak: `http://localhost:${window.KEYCLOAK_PORT}/realms/master/protocol/openid-connect`,
  scope: "openid profile email scoutnet-memberships",
};
