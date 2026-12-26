<#-- Minimal spike template. Data contract: see AccountChooserAuthenticator#buildTemplateData -->
<!DOCTYPE html>
<html lang="sv">
<head>
  <meta charset="utf-8">
  <title>Välj konto</title>
  <style>
    body { font-family: sans-serif; max-width: 30em; margin: 2em auto; }
    .acct { display: block; width: 100%; text-align: left; padding: .6em; margin: .4em 0; border: 1px solid #888; background: #fff; }
    .acct[disabled] { opacity: .5; }
    .pre { border: 2px solid #06c; }
    .badge { font-size: .8em; color: #555; }
  </style>
</head>
<body id="scoutid-chooser" data-mode="${scoutid.mode}">
  <h1>Välj konto för <span id="service-name">${scoutid.serviceName}</span></h1>
  <form method="post" action="${url.loginAction}">
    <#list scoutid.accounts as a>
      <button class="acct <#if a.preselected>pre</#if>" type="submit" name="${scoutid.fields.action}" value="select"
              data-key="${a.key}" <#if !a.eligible>disabled</#if>
              onclick="this.form.elements['${scoutid.fields.account}'].value='${a.key}'">
        <strong class="name">${a.displayName}</strong>
        <#if a.memberNo??><span class="member">(${a.memberNo})</span></#if>
        <#if a.primaryGroup??><br><span class="group">${a.primaryGroup}</span></#if>
        <br><span class="badge">${a.badge}<#if a.lastUsed> · last-used</#if><#if !a.eligible> · ${a.ineligibleReason}</#if></span>
      </button>
    </#list>
    <input type="hidden" name="${scoutid.fields.account}" value="">
    <p>
      <button type="submit" name="${scoutid.fields.action}" value="add" id="scoutid-add">Lägg till konto</button>
      <button type="submit" name="${scoutid.fields.action}" value="logout_all" id="scoutid-logout-all">Logga ut från alla konton</button>
    </p>
  </form>
</body>
</html>
