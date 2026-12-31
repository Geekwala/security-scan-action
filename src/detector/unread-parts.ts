/**
 * Parts of a dependency file that the API does not read. It says nothing about them, so without
 * this check a scan of the rest would pass as a complete one.
 *
 * This runs on files that the API accepted. A file that this code cannot follow from start to end
 * is therefore one that the two read differently, and it is reported, never taken as complete.
 */

import * as path from 'path';

export function findUnreadParts(filePath: string, content: string): string[] {
  const name = path.basename(filePath).toLowerCase();
  if (name === 'pom.xml') return unreadInPom(content);
  if (name === 'bom.json' || name.endsWith('.cdx.json')) return unreadInCycloneDx(content);
  return [];
}

const NOT_UNDERSTOOD = 'content that this action could not follow, so it may hold more packages';

function counted(count: number, one: string, many: string): string[] {
  return count === 0 ? [] : [`${count} ${count === 1 ? one : many}`];
}

/**
 * One comment, CDATA section, processing instruction, tag or run of text at a time. XML allows more
 * characters in a name, such as invisible ones. A tag with one matches nothing here, so the file
 * counts as not understood.
 */
const XML_TOKEN =
  /<!--[\s\S]*?-->|<!\[CDATA\[([\s\S]*?)\]\]>|<\?[\s\S]*?\?>|<(\/?)([\p{L}_][\p{L}\p{M}\p{N}_.:-]*)(?=[ \t\r\n/>])((?:[^<>"']|"[^"<]*"|'[^'<]*')*)>|([^<]+)/gu;

/** Encodings in which the markup reads the same as in UTF-8, which is how this action reads it */
const PLAIN_ENCODING = /^(utf-?8|(us-)?ascii|latin1|iso-8859-\d+|(windows-|cp)125\d)$/i;

const PROPERTY_REFERENCE = /\$\{([^${}]+)\}/g;

/**
 * Maven gives these its own value, whatever <properties> says, and the API takes that one. Tested
 * with Maven 3.9.16. It takes other names, such as project.jackson.version, from <properties>.
 */
const SET_BY_MAVEN = new RegExp(
  '^((project|pom)\\.(modelVersion|parent|groupId|artifactId|version|packaging|name|description|url|' +
    'inceptionYear|organization|licenses|developers|contributors|mailingLists|prerequisites|modules|' +
    'scm|issueManagement|ciManagement|distributionManagement|properties|dependencyManagement|' +
    'dependencies|repositories|pluginRepositories|build|reporting|profiles|id|pomFile|' +
    'projectDirectory|modelEncoding|childProjectUrlInheritAppendPath|basedir|baseUri)(?![\\w-])|basedir$|(maven\\.)?build\\.timestamp$)'
);

/** Maven finds project.Version too: it does not mind a capital first letter */
function isSetByMaven(property: string): boolean {
  return SET_BY_MAVEN.test(property.replace(/^(project|pom)\.[A-Z]/, start => start.toLowerCase()));
}

/** ${ can be written as &#36;{ */
function decodeCharacters(text: string): string {
  return text.replace(/&#(?:x([0-9a-f]+)|(\d+));/gi, (_match, hex?: string, decimal?: string) => {
    const code = hex ? parseInt(hex, 16) : Number(decimal);
    return code <= 0x10ffff ? String.fromCodePoint(code) : '';
  });
}

/**
 * The API reads the first <dependencies> and <properties> of the project itself. Maven and the API
 * differ on what is unusual there: Maven ignores namespaces, for example. So everything but plain
 * elements is reported, and not judged.
 */
function unreadInPom(content: string): string[] {
  const [declaration] = /<\?xml[^>]*>/.exec(content) ?? [''];
  const encoding = /encoding\s*=\s*["']([^"']*)/i.exec(declaration);
  if (encoding && !PLAIN_ENCODING.test(encoding[1])) return [NOT_UNDERSTOOD];

  const open: string[] = [];
  const properties = new Map<string, string>();
  const profileProperties = new Set<string>();
  const sections = new Set<string>();
  let versions = '';
  let modules = 0;
  let profileDependencies = 0;
  let unusual = 0;
  let followed = 0;
  let hasProject = false;

  for (const token of content.matchAll(XML_TOKEN)) {
    const [all, cdata, slash, name, attributes = '', text] = token;
    followed += all.length;

    if (name === undefined) {
      const value = cdata ?? decodeCharacters(text ?? '');
      const [root, section, item] = open;
      if (open.join('/') === 'project/dependencies/dependency/version') {
        versions += value;
      } else if (root === 'project' && section === 'properties' && item) {
        properties.set(item, (properties.get(item) ?? '') + value);
      }
      continue;
    }

    if (slash) {
      open.pop();
      continue;
    }

    open.push(name);
    if (open[0] !== 'project') return [NOT_UNDERSTOOD];
    hasProject = true;
    const at = open.join('/');
    if (/^project\/(profiles\/profile\/)?(modules\/module|subprojects\/subproject)$/.test(at)) {
      modules++;
    } else if (at === 'project/profiles/profile/dependencies/dependency') {
      profileDependencies++;
    } else if (/^project\/profiles\/profile\/properties\/[^/]+$/.test(at)) {
      profileProperties.add(name);
    }
    if (open.length > 1 && ['dependencies', 'properties'].includes(open[1])) {
      if (open.length === 2 && sections.has(name)) unusual++;
      sections.add(open[1]);
      if (name.includes(':') || /[^ \t\r\n/]/.test(attributes)) unusual++;
    } else if (open.length === 2 && name.includes(':')) {
      unusual++;
    }
    if (attributes.endsWith('/')) open.pop();
  }

  if (!hasProject || followed !== content.length || open.length > 0) return [NOT_UNDERSTOOD];

  // A property matters only when a version that the API resolved depends on it
  const used = new Set<string>();
  const pending = [versions];
  while (pending.length > 0) {
    for (const [, property] of pending.pop()!.matchAll(PROPERTY_REFERENCE)) {
      if (used.has(property)) continue;
      used.add(property);
      pending.push(properties.get(property) ?? '');
    }
  }
  // In another encoding than UTF-8, Maven and the API see other letters here than this action
  if ([...used].some(property => /[^ -~]/.test(property))) return [NOT_UNDERSTOOD];

  const changeable = [...used].filter(
    property => profileProperties.has(property) || isSetByMaven(property)
  );

  return [
    ...counted(modules, 'module with its own pom.xml', 'modules, each with its own pom.xml'),
    ...counted(profileDependencies, 'dependency in <profiles>', 'dependencies in <profiles>'),
    ...counted(
      changeable.length,
      'version property that a profile or Maven itself changes',
      'version properties that a profile or Maven itself changes'
    ),
    ...counted(
      unusual,
      'attribute, prefix or repeated list that the API and Maven read differently',
      'attributes, prefixes or repeated lists that the API and Maven read differently'
    ),
  ];
}

type Component = { name?: unknown; version?: unknown; purl?: unknown; components?: unknown };

/** The API also reads a list that is written as an object */
function componentsOf(parent: Component | null | undefined): Component[] {
  const { components } = parent ?? {};
  return components && typeof components === 'object'
    ? Object.values(components).filter(component => component && typeof component === 'object')
    : [];
}

/** The purl types that the API can check, from PackageUrlBuilder of the GeekWala app */
const PURL_TYPES = ['npm', 'pypi', 'maven', 'composer', 'golang', 'cargo', 'gem', 'nuget'];

/**
 * What the API goes by, as it is written: two components with the same key are looked up as the
 * same package. Undefined when the API cannot check the purl.
 */
function packageKey({ purl, version }: Component): string | undefined {
  if (typeof purl !== 'string' || !purl.startsWith('pkg:')) return undefined;
  const [name] = purl.split(/[?#]/);
  const slash = name.indexOf('/');
  const at = name.lastIndexOf('@');
  const checkable =
    PURL_TYPES.includes(name.slice(4, slash).toLowerCase()) &&
    at > slash + 1 &&
    at < name.length - 1;
  return checkable ? JSON.stringify([name, version]) : undefined;
}

/** The API reads the top-level components, not the ones nested inside them */
function unreadInCycloneDx(content: string): string[] {
  let bom: Component & { metadata?: { component?: Component } };
  try {
    // The API ignores a byte order mark and other invisible characters around the document
    bom = JSON.parse(content.slice(content.indexOf('{'), content.lastIndexOf('}') + 1));
  } catch {
    return [NOT_UNDERSTOOD];
  }

  const topLevel = componentsOf(bom);
  // The API skips a component without a name
  const named = topLevel.filter(({ name }) => typeof name === 'string' && /[^\s\0]/.test(name));
  const read = new Set(named.map(packageKey));
  // The parts of the project itself are not dependencies, but what is inside them can be
  const pending = [...topLevel, ...componentsOf(bom.metadata?.component)];
  let unread = 0;

  while (pending.length > 0) {
    for (const nested of componentsOf(pending.pop())) {
      const key = packageKey(nested);
      if (key && !read.has(key)) unread++;
      pending.push(nested);
    }
  }

  return counted(
    unread,
    'component nested inside another component',
    'components nested inside other components'
  );
}
