<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/template.ftl (Apache-2.0). Changed: the layout.
     Kept as they were: the messages, the way back to another method, and the checks for a session in another tab. -->
<#macro print kind="mark">
<svg class="${kind}" viewBox="16 14 96 100" aria-hidden="true"><defs><clipPath id="lit"><path d="M0 0h128v68H0z"/></clipPath><clipPath id="rest"><path d="M0 74h128v54H0z"/></clipPath><g id="ridges" fill="none" stroke-width="9" stroke-linecap="round"><path d="M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92"/><path d="M40 104V60A24 24 0 0 1 88 60V98"/><path d="M64 60V106"/></g></defs><g clip-path="url(#lit)"><use href="#ridges" class="lit"/></g><g clip-path="url(#rest)"><use href="#ridges" class="rest"/></g></svg>
</#macro>

<#macro registrationLayout bodyClass="" displayInfo=false displayMessage=true displayRequiredFields=false>
<#local heading><#nested "header"></#local>
<!DOCTYPE html>
<html lang="${lang}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <title>${heading} - ${realm.displayName!''}</title>
    <link rel="icon" href="${url.resourcesPath}/img/favicon.ico" />
    <#list properties.styles?split(' ') as style>
        <link href="${url.resourcesPath}/${style}" rel="stylesheet" />
    </#list>
    <script type="importmap">
        {
            "imports": {
                "rfc4648": "${url.resourcesCommonPath}/vendor/rfc4648/rfc4648.js"
            }
        }
    </script>
    <#if scripts??>
        <#list scripts as script>
            <script src="${script}" type="text/javascript"></script>
        </#list>
    </#if>
    <script type="module" src="${url.resourcesPath}/js/passwordVisibility.js"></script>
    <script type="module">
        <#outputformat "JavaScript">
        import { startSessionPolling } from ${(url.resourcesPath + "/js/authChecker.js")?c};

        startSessionPolling(
            ${url.ssoLoginInOtherTabsUrl?c}
        );
        </#outputformat>
    </script>
    <#if authenticationSession??>
        <script type="module">
            <#outputformat "JavaScript">
            import { checkAuthSession } from ${(url.resourcesPath + "/js/authChecker.js")?c};

            checkAuthSession(
                ${authenticationSession.authSessionIdHash?c}
            );
            </#outputformat>
        </script>
    </#if>
</head>

<body class="${bodyClass}" data-page-id="login-${pageId}">
<div class="art" aria-hidden="true"><p>${realm.displayName!''}</p></div>
<main>
    <#nested "step">
    <@print/>
    <h1 id="kc-page-title">${heading}</h1>

    <#if auth?has_content && auth.showUsername() && !auth.showResetCredentials()>
        <#nested "show-username">
        <p class="who">${msg("signingInAs")} <strong id="kc-attempted-username">${auth.attemptedUsername}</strong>
            <a id="reset-login" href="${url.loginRestartFlowUrl}">${msg("notYou")}</a></p>
    </#if>

    <#-- A person who chose to add something does not need to be told that it is required. -->
    <#if displayMessage && message?has_content && (message.type != 'warning' || !isAppInitiatedAction??)>
        <p class="notice ${message.type}" role="<#if message.type = 'error'>alert<#else>status</#if>">${message.summary}</p>
    </#if>

    <#nested "form">

    <#if auth?has_content && auth.showTryAnotherWayLink()>
        <form id="kc-select-try-another-way-form" action="${url.loginAction}" method="post" novalidate="novalidate">
            <input type="hidden" name="tryAnotherWay" value="on"/>
            <button id="try-another-way" type="submit" class="quiet">${msg("doTryAnotherWay")}</button>
        </form>
    </#if>

    <#nested "socialProviders">
    <#if displayInfo>
        <div id="kc-info"><#nested "info"></div>
    </#if>
</main>
</body>
</html>
</#macro>
