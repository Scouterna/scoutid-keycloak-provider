<#-- Minimal spike template, single-account variant ("Fortsätt som"). Contract: AccountChooserAuthenticator#buildTemplateData -->
<!DOCTYPE html>
<html lang="sv">
<head><meta charset="utf-8"><title>Fortsätt</title></head>
<body id="scoutid-continue" data-mode="${scoutid.mode}">
  <#assign a = scoutid.accounts[0]>
  <h1>Fortsätt till <span id="service-name">${scoutid.serviceName}</span></h1>
  <form method="post" action="${url.loginAction}">
    <input type="hidden" name="${scoutid.fields.account}" value="${a.key}">
    <p><strong class="name">${a.displayName}</strong>
       <#if a.memberNo??><span class="member">(${a.memberNo})</span></#if>
       <#if a.primaryGroup??><br><span class="group">${a.primaryGroup}</span></#if></p>
    <button type="submit" name="${scoutid.fields.action}" value="continue" id="scoutid-continue-btn">Fortsätt som ${a.displayName}</button>
    <button type="submit" name="${scoutid.fields.action}" value="add" id="scoutid-add">Använd ett annat konto</button>
    <button type="submit" name="${scoutid.fields.action}" value="logout_all" id="scoutid-logout-all">Logga ut från alla konton</button>
  </form>
</body>
</html>
