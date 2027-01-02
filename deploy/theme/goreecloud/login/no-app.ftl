<#-- Somebody has an account, but was not given this app. One line of the print is not lit yet, and the app waits at its
     end. The engine has refused already, see PersonAccess; this page only says so. The first button takes that answer to the app.
     That attempt to sign in is over. Somebody else signs this person out first, on the page that asks.
     "ended" says when somebody's time with the app was over. The browser knows its own time zone, so ended.js writes the moment. -->
<#import "template.ftl" as layout>
<#assign icon = ((properties["app." + client.clientId])!"")?keep_before(" ")>
<@layout.registrationLayout bodyClass="waits" displayMessage=false; section>
    <#if section = "header">
        ${msg(ended?has_content?then("endedTitle", "noAppTitle"), client.name?has_content?then(client.name, client.clientId))}
    <#elseif section = "form">
        <#if ended?has_content>
        <p class="lead"><span id="ended" data-at="${ended}" data-words="${msg("endedAt")}"></span>${((properties["after." + client.clientId])!"")} ${msg("endedLead")}</p>
        <script type="module" src="${url.resourcesPath}/js/ended.js?${properties.fresh!}"></script>
        <#else>
        <p class="lead">${msg("noAppLead")}</p>
        </#if>
        <p class="who">${msg("signedInAs")} <strong>${person}</strong> <a id="notYou" href="/realms/${realm.name?url('UTF-8')}/protocol/openid-connect/logout?client_id=${client.clientId?url('UTF-8')}">${msg("notYou")}</a></p>
        <a id="backToApplication" class="main" href="${backToApp}">${msg("backToApplication")}</a>
        <a id="myAccount" class="quiet" href="/account/">${msg("lookAtAccount")}</a>
        <div class="waiting" aria-hidden="true">
            <svg viewBox="15 14 104 114"><path class="arch" d="M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8"/><path class="on" d="M59.5 68v-8a4.5 4.5 0 0 1 9 0v8zM20 74h9v10a4.5 4.5 0 0 1-9 0zM35.5 74h9v30a4.5 4.5 0 0 1-9 0zM59.5 74h9v32a4.5 4.5 0 0 1-9 0zM83.5 74h9v14a4.5 4.5 0 0 1-9 0z"/><path class="off" d="M99 74h9v14a4.5 4.5 0 0 1-9 0z"/></svg>
            <#if icon?has_content><img src="${icon?starts_with("/")?then(icon, url.resourcesPath + "/img/" + icon)}" alt=""></#if>
        </div>
    </#if>
</@layout.registrationLayout>
