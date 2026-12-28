<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/template.ftl (Apache-2.0). Changed: the layout.
     Kept as they were: the messages, the way back to another method, and the checks for a session in another tab. -->
<#macro print kind="mark">
<svg class="${kind}" viewBox="16 14 96 100" aria-hidden="true"><defs><clipPath id="lit"><path d="M0 0h128v68H0z"/></clipPath><clipPath id="rest"><path d="M0 74h128v54H0z"/></clipPath><g id="ridges" fill="none" stroke-width="9" stroke-linecap="round"><path d="M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92"/><path d="M40 104V60A24 24 0 0 1 88 60V98"/><path d="M64 60V106"/></g></defs><g clip-path="url(#lit)"><use href="#ridges" class="lit"/></g><g clip-path="url(#rest)"><use href="#ridges" class="rest"/></g></svg>
</#macro>

<#-- The print as in My account: its lines light up for what already protects the account. -->
<#macro growing lit kind>
<svg class="growing ${kind}" viewBox="16 14 96 100" aria-hidden="true"><path class="arch" d="M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8"/><path class="on" d="M59.5 68v-8a4.5 4.5 0 0 1 9 0v8z"/><#list ["M20 74h9v10a4.5 4.5 0 0 1-9 0z", "M35.5 74h9v30a4.5 4.5 0 0 1-9 0z", "M59.5 74h9v32a4.5 4.5 0 0 1-9 0z", "M83.5 74h9v24a4.5 4.5 0 0 1-9 0z", "M99 74h9v18a4.5 4.5 0 0 1-9 0z"] as line><path class="${(line?index lt lit)?then("on", "off")}" d="${line}"/></#list></svg>
</#macro>

<#-- What somebody sees before the first step, or after a break in the middle. Without a script, the step itself shows. -->
<#macro intro step lit>
<section class="intro" aria-labelledby="hello">
    <p class="brand"><img src="${url.resourcesPath}/img/icon.svg" alt="">${realm.displayName!''}</p>
    <@growing lit "big"/>
    <h1 id="hello" tabindex="-1">${msg("setupHello" + step)}</h1>
    <p class="lead">${msg("setupAbout" + step)}</p>
    <#if step = 1><p class="lead">${msg("setupSeen")}</p></#if>
    <button type="button" class="main" id="begin">${msg((step = 1)?then("setupBegin", "setupGoOn"))}</button>
</section>
<script>
    <#outputformat "JavaScript">
    (() => {
        // This tab remembers that somebody is in the middle of it. Nothing else is kept.
        const place = "identity-setup", tab = { get: () => { try { return sessionStorage.getItem(place); } catch { return "1"; } }, set: () => { try { sessionStorage.setItem(place, "1"); } catch { } } };
        if (tab.get()) return;
        const name = document.title;
        document.body.classList.add("greets");
        document.title = document.getElementById("hello").textContent + " - " + ${(realm.displayName!'')?c};
        document.getElementById("begin").addEventListener("click", () => {
            tab.set();
            document.body.classList.remove("greets");
            document.title = name;
            const heading = document.getElementById("kc-page-title");
            heading.tabIndex = -1;
            heading.focus({ preventScroll: true });
            scrollTo(0, 0);
        });
    })();
    </#outputformat>
</script>
</#macro>

<#macro registrationLayout step=0 opens=false bodyClass="" displayInfo=false displayMessage=true displayRequiredFields=false>
<#local heading><#nested "header"></#local>
<#local lit = [0, 0, 1, 3][step]>
<!DOCTYPE html>
<html lang="${lang}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <title>${heading} - ${realm.displayName!''}</title>
    <meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">
    <meta name="theme-color" content="#0c1222" media="(prefers-color-scheme: dark)">
    <link rel="icon" href="/favicon.ico" sizes="32x32">
    <link rel="icon" href="/icon.svg" type="image/svg+xml">
    <link rel="apple-touch-icon" href="/apple-touch-icon.png">
    <link rel="manifest" href="/manifest.webmanifest">
    <#list properties.styles?split(' ') as style>
        <link href="${url.resourcesPath}/${style}?${properties.fresh!}" rel="stylesheet" />
    </#list>
    <#if opens><link href="${url.resourcesPath}/css/opening.css?${properties.fresh!}" rel="stylesheet" /></#if>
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

<body class="${bodyClass}<#if step gt 0> first</#if>" data-page-id="login-${pageId}">
<div class="art" aria-hidden="true"><p class="brand"><img src="${url.resourcesPath}/img/icon.svg" alt="">${realm.displayName!''}</p><#if step gt 0><@growing lit "large"/></#if></div>
<main>
    <#if step gt 0 && !(message?has_content && message.type = 'error') && !messagesPerField.existsError('password','password-confirm')><@intro step lit/></#if>
    <p class="brand"><img src="${url.resourcesPath}/img/icon.svg" alt="">${realm.displayName!''}</p>
    <#if step gt 0>
        <p class="step"><@growing lit "mini"/>${msg("setupStep", step)}</p>
        <@growing lit "big"/>
    <#else>
        <@print/>
    </#if>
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
