// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import { defineConfig } from 'vitepress'
import cedarGrammar from './languages/cedar.tmLanguage.json' with { type: 'json' }
import regoGrammar from './languages/rego.tmLanguage.json' with { type: 'json' }
import dogwoodGrammar from './languages/dogwood.tmLanguage.json' with { type: 'json' }

// Versioned documentation. `scripts/build-versions.sh` builds every version on every deploy and
// passes these in; a plain `npm run docs:dev` or `docs:build` is the `latest` site on its own.
//
//   DOCS_VERSION   the version this build is: `latest`, or `MAJOR.MINOR` such as `0.4`
//   DOCS_VERSIONS  JSON list of every published `MAJOR.MINOR`, newest first, for the menu
//   DOCS_ROOT_URL  absolute URL of the site root, where `latest` lives
//   VITEPRESS_BASE path of this build: the root for `latest`, `<root>/MAJOR.MINOR/` for a version
const version = process.env.DOCS_VERSION || 'latest'
const versions: string[] = JSON.parse(process.env.DOCS_VERSIONS || '[]')
const rootUrl = (process.env.DOCS_ROOT_URL || '').replace(/\/+$/, '')

// GitHub Pages serves the site below the repository path; the deploy script passes it in.
const base = `/${(process.env.VITEPRESS_BASE ?? '').replace(/^\/+|\/+$/g, '')}/`.replace(/^\/\/$/, '/')

// Other versions are other sites under the same root, so they are linked by absolute URL. Without
// a root URL (a local build) only this site exists, and `latest` is its own home page.
// Every plane, in the order a Host meets them: the Platform Plane first, where every Host and client
// starts, then the three it names for the partition, then a cluster's Control and Data Planes. The
// menu lists them in this order.
const planeItem = (name: string, link: string, line: string) => ({
  text: `${name}<small class="pg-menu-line">${line}</small>`,
  link
})

// Every plane, and the command line, is a section of its own: a landing page (`<section>.md`), its
// pages under `<section>/`, and a sidebar that lists only them. The plane in view is named in the bar
// (CurrentPlane.vue); the Planes menu moves between them.
const section = (title: string, base: string, pages: [string, string][]) => [
  {
    text: title,
    items: [{ text: 'Overview', link: base }, ...pages.map(([text, slug]) => ({ text, link: `${base}/${slug}` }))]
  }
]

// Each plane is its overview, explained as How it works explains Permguard, and the detail pages
// listed here.
const platformSidebar = section('Platform Plane', '/platform-plane', [])

const authoritySidebar = section('Authority Plane', '/authority-plane', [
  ['Refusals & SIEM', 'refusals'],
  ['Another product', 'another-product']
])

const auditSidebar = section('Audit Plane', '/audit-plane', [])

const inventorySidebar = section('Inventory Plane', '/inventory-plane', [])

const controlSidebar = section('Control Plane', '/control-plane', [])

const dataSidebar = section('Data Plane', '/data-plane', [['SDKs', 'sdks']])

const commandLineSidebar = section('Command Line', '/command-line', [
  ['Configuration', 'configuration'],
  ['Workspaces & Policies', 'workspaces'],
  ['Zones & Ledgers', 'zones-and-ledgers'],
  ['Decisions & Evidence', 'decisions'],
  ['Authority', 'authority'],
  ['Server Operations', 'operations']
])

const versionLink = (target: string) => ({
  text: target,
  link: rootUrl ? `${rootUrl}/${target === 'latest' ? '' : `${target}/`}` : '/',
  target: '_self',
  noIcon: true
})

export default defineConfig({
  base,
  title: 'Permguard Docs',
  description: 'The documentation of Permguard: authorization and trust for the agentic era.',
  head: [
    ['link', { rel: 'icon', type: 'image/x-icon', href: `${base}permguard/favicon.ico` }]
  ],
  cleanUrls: true,
  // Shared blocks that pages include (`<!--@include: ../snippets/x.md-->`): written once, never pages.
  srcExclude: ['snippets/**'],
  // The policy languages are not in Shiki's bundle; their grammars live in `.vitepress/languages`,
  // with their sources and licences in the README beside them.
  markdown: {
    languages: [
      { ...cedarGrammar, name: 'cedar' },
      { ...regoGrammar, name: 'rego' },
      { ...dogwoodGrammar, name: 'dogwood', aliases: ['dw'] }
    ]
  },
  // A page that moved keeps its old address as a stub whose frontmatter names the new one,
  // `redirect: /authority-plane`; the refresh carries this build's base, so it lands in the same
  // version of the documentation.
  transformHead({ pageData }) {
    const target = pageData.frontmatter.redirect
    if (typeof target !== 'string') return
    const url = `${base}${target.replace(/^\/+/, '')}`
    return [
      ['meta', { 'http-equiv': 'refresh', content: `0; url=${url}` }],
      ['link', { rel: 'canonical', href: url }],
      ['meta', { name: 'robots', content: 'noindex' }]
    ]
  },
  // Dark by default, like permguard.com; the toggle still offers light.
  appearance: 'dark',
  themeConfig: {
    // Read by the home page to say which version it documents.
    docsVersion: version,
    logo: {
      light: '/permguard/nav-wordmark-white.svg',
      dark: '/permguard/nav-wordmark-white.svg',
      alt: 'Permguard'
    },
    siteTitle: '<span class="pg-docs-label">Docs</span>',
    // `Home` is listed first, and the home page hides it (see `pg-page-home` in custom.css).
    nav: [
      { text: 'Home', link: '/' },
      // A section is a link; its pages are listed by the sidebar of the section, not by a menu.
      { text: 'How it works', link: '/how-it-works', activeMatch: '^/how-it-works' },
      { text: 'Command Line', link: '/command-line', activeMatch: '^/command-line' },
      {
        text: 'Planes',
        activeMatch: '^/(platform|authority|audit|inventory|control|data)-plane',
        items: [
          planeItem('Platform Plane', '/platform-plane', 'Where every Host and client starts'),
          planeItem('Authority Plane', '/authority-plane', 'Identities, sources, permissions, tokens'),
          planeItem('Audit Plane', '/audit-plane', 'Audit trails of every Host'),
          planeItem('Inventory Plane', '/inventory-plane', 'What every Host runs'),
          planeItem('Control Plane', '/control-plane', 'Policies, decision logs, events'),
          planeItem('Data Plane', '/data-plane', 'Decisions beside the workload')
        ]
      },
      // Inside a plane, the bar names it after the menu; elsewhere this renders nothing.
      { component: 'PgCurrentPlane' },
      {
        text: version,
        items: [
          { items: ['latest', ...versions].map(versionLink) },
          { items: [{ text: 'Release notes', link: '/release-notes' }, { text: 'Changelog', link: 'https://github.com/permguard/permguard/blob/main/CHANGELOG.md' }] }
        ]
      }
    ],
    // How it works and the planes carry a sidebar. A key has no trailing slash so that it matches the
    // section's own page, `how-it-works.md` or `authority-plane.md`, as well as every page under it:
    // the overview is a `layout: page`, which VitePress still gives a sidebar.
    sidebar: {
      '/platform-plane': platformSidebar,
      '/authority-plane': authoritySidebar,
      '/audit-plane': auditSidebar,
      '/inventory-plane': inventorySidebar,
      '/control-plane': controlSidebar,
      '/data-plane': dataSidebar,
      '/command-line': commandLineSidebar,
      '/how-it-works': [
        {
          text: 'Start',
          items: [
            { text: 'Overview', link: '/how-it-works' },
            { text: 'Install', link: '/how-it-works/install' },
            { text: 'Containers', link: '/how-it-works/container-images' },
            { text: 'Getting Started', link: '/how-it-works/getting-started' }
          ]
        },
        {
          text: 'Concepts',
          items: [
            { text: 'Policy as Code', link: '/how-it-works/policy-languages' },
            { text: 'Temporal Authorization', link: '/how-it-works/temporal-authorization' },
            { text: 'Zones & Ledgers', link: '/how-it-works/zones-and-ledgers' },
            { text: 'Git-like Versioning', link: '/how-it-works/policy-storage' },
            { text: 'Policy Delivery', link: '/how-it-works/policy-lifecycle' },
            { text: 'Decision Path', link: '/how-it-works/decision-lifecycle' },
            { text: 'Verifiable Evidence', link: '/how-it-works/evidence' },
            { text: 'Server, Host & Planes', link: '/how-it-works/architecture' },
            { text: 'Bring Your Own Data Plane', link: '/how-it-works/bring-your-own-data-plane' }
          ]
        },
        {
          text: 'Reference',
          items: [
            { text: 'Glossary', link: '/how-it-works/glossary' }
          ]
        }
      ]
    },
    search: {
      provider: 'local',
      options: {
        // A page draws its title in its hero, a raw HTML `<h1>` the search index neither anchors nor
        // counts, so a page without a Markdown `#` heading of its own is indexed under its
        // frontmatter title and description, as in the handbook.
        _render(src, env, md) {
          const html = md.render(src, env)
          const { title, description } = env.frontmatter ?? {}
          if (!title || /^#\s/m.test(src)) return html
          return md.render(`# ${title}\n\n${description ?? ''}\n`, {}) + html
        }
      }
    },
    socialLinks: [
      {
        icon: {
          svg: '<svg viewBox="0 0 24 24" style="fill:none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9" style="fill:none"/><path d="M3 12h18M12 3c2.25 2.47 3.4 5.47 3.4 9S14.25 18.53 12 21c-2.25-2.47-3.4-5.47-3.4-9S9.75 5.47 12 3Z" style="fill:none"/></svg>'
        },
        link: 'https://www.permguard.com/',
        ariaLabel: 'Permguard website'
      },
      { icon: 'x', link: 'https://x.com/permguard', ariaLabel: 'Permguard on X' },
      { icon: 'linkedin', link: 'https://www.linkedin.com/showcase/permguard/', ariaLabel: 'Permguard on LinkedIn' },
      { icon: 'github', link: 'https://github.com/permguard/permguard' }
    ]
  }
})
