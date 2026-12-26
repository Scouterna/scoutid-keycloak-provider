window.PORTAL = {
  name: "Ledarportalen",
  description: "Endast eget konto (aldrig vårdnadshavarsession)",
  clientId: "ledarportalen",
  color: "#2e7d32",
  background: "#e6f4e7",
  keycloak: `http://localhost:${window.KEYCLOAK_PORT}/realms/master/protocol/openid-connect`,
  scope: "openid profile email scoutnet-memberships",
};
