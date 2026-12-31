/**
 * What the API leaves out of a file without saying so. Checked on 2026-12-30 against the
 * PomXmlParser and CycloneDxJsonParser of the GeekWala app: neither sends a warning for these.
 */

import { findUnreadParts } from '../../src/detector/unread-parts';

const dependency = (version = '1.0') =>
  `<dependency><groupId>a</groupId><artifactId>b</artifactId><version>${version}</version></dependency>`;

const pom = (body: string) =>
  `<?xml version="1.0"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">${body}</project>`;

const inPom = (body: string) => findUnreadParts('pom.xml', pom(body));

const UNUSUAL = ['1 attribute, prefix or repeated list that the API and Maven read differently'];

const OVERRIDDEN = ['1 version property that a profile or Maven itself changes'];

describe('pom.xml', () => {
  it('is read in full when it lists only its own dependencies', () => {
    expect(
      inPom(
        `<parent><groupId>p</groupId></parent><properties><v>1.0</v></properties>
         <dependencyManagement><dependencies>${dependency()}</dependencies></dependencyManagement>
         <dependencies>${dependency('${v}')}</dependencies>`
      )
    ).toEqual([]);
  });

  it.each(['core/pom.xml', './pom.xml'])('is recognized as %s', name => {
    expect(findUnreadParts(name, pom('<modules><module>a</module></modules>'))).toHaveLength(1);
  });

  it('counts the modules, also those in a profile', () => {
    expect(inPom('<modules><module>a</module></modules>')).toEqual([
      '1 module with its own pom.xml',
    ]);
    expect(
      inPom(
        `<modules><module>a</module></modules><subprojects><subproject>b</subproject></subprojects>
         <profiles><profile><modules><module>c</module></modules></profile></profiles>`
      )
    ).toEqual(['3 modules, each with its own pom.xml']);
  });

  it('counts the dependencies in profiles', () => {
    expect(
      inPom(`<dependencies>${dependency()}</dependencies><profiles>
        <profile><id>x</id><dependencies>${dependency()}${dependency()}</dependencies></profile>
        <profile><dependencies>${dependency()}</dependencies></profile></profiles>`)
    ).toEqual(['3 dependencies in <profiles>']);
  });

  describe('a property that a profile changes', () => {
    const withProfile = (version: string, properties: string, changed: string) =>
      inPom(`<properties>${properties}</properties><dependencies>${dependency(version)}</dependencies>
        <profiles><profile><properties>${changed}</properties></profile></profiles>`);

    it.each([
      ['directly', '${v}', '<v>1.0</v>'],
      ['through another property', '${w}', '<w>${v}</w><v>1.0</v>'],
      ['written as a character reference', '&#36;&#x7B;v}', '<v>1.0</v>'],
      ['in a CDATA section', '<![CDATA[${v}]]>', '<v>1.0</v>'],
      ['around a comment', '$<!-- -->{v}', '<v>1.0</v>'],
    ])('is reported when a version uses it %s', (_how, version, properties) => {
      expect(withProfile(version, properties, '<v>2.0</v>')).toEqual(OVERRIDDEN);
    });

    it('is not reported when no version uses it', () => {
      expect(
        withProfile(
          '1.0',
          '<skipITs>${skipTests}</skipITs><skipTests>false</skipTests>',
          '<skipTests>true</skipTests>'
        )
      ).toEqual([]);
    });

    // The API does not use these, so the versions it checks stay the same
    it.each([
      ['scope', '<scope>${v}</scope>'],
      ['classifier', '<classifier>${v}</classifier>'],
      ['exclusion', '<exclusions><exclusion><version>${v}</version></exclusion></exclusions>'],
    ])('is not reported when only a %s uses it', (_what, element) => {
      expect(withProfile(`1.0</version>${element}<version>`, '<v>a</v>', '<v>b</v>')).toEqual([]);
    });

    it('does not loop on properties that refer to each other', () => {
      expect(withProfile('${a}', '<a>${b}</a><b>${a}</b>', '<b>2</b>')).toEqual(OVERRIDDEN);
    });
  });

  // Tested with Maven 3.9.16: it sets the first group itself, and takes the second from <properties>
  const withProperty = (name: string) =>
    inPom(`<version>2.14.1</version><properties><${name}>2.17.1</${name}></properties>
      <dependencies>${dependency(`\${${name}}`)}</dependencies>`);

  it.each([
    'project.version',
    'pom.version',
    'project.Version',
    'pom.ArtifactId',
    'project.childProjectUrlInheritAppendPath',
    'project.scm.tag',
    'project.build.finalName',
    'basedir',
    'build.timestamp',
    'maven.build.timestamp',
  ])('reports ${%s} as a version', name => {
    expect(withProperty(name)).toEqual(OVERRIDDEN);
  });

  it.each(['project.jackson.version', 'project.versions.x', 'pom.jackson.version', 'version'])(
    'accepts ${%s} as a version',
    name => {
      expect(withProperty(name)).toEqual([]);
    }
  );

  // Maven 3.9.16 uses 2.14.1 in the first three and refuses the rest. The API checks another
  // version or list, without a warning.
  describe('what the API and Maven read differently', () => {
    const use = `<dependencies>${dependency('${v}')}</dependencies>`;
    const POM_NS = 'http://maven.apache.org/POM/4.0.0';

    it.each([
      ['a property with a prefix', `<properties><v>2.14.1</v><m:v>2.17.1</m:v></properties>${use}`],
      [
        'a property with its own xmlns',
        `<properties><v>2.17.1</v><v xmlns="x">2.14.1</v></properties>${use}`,
      ],
      [
        'an xmlns after an attribute that looks like one',
        `<properties><v>2.17.1</v><v a=" xmlns='${POM_NS}'" xmlns="x">2.14.1</v></properties>${use}`,
      ],
      [
        'a dependency with its own xmlns',
        `<dependencies>${dependency()}<dependency xmlns="x"/></dependencies>`,
      ],
      [
        'a list with a prefix',
        `<m:dependencies xmlns:m="${POM_NS}">${dependency()}</m:dependencies><dependencies/>`,
      ],
      ['properties with a prefix', `<m:properties><v>2</v></m:properties>`],
      ['a second list', `<dependencies>${dependency()}</dependencies><dependencies/>`],
      ['second properties', `<properties/><properties><v>2</v></properties>`],
    ])('is reported: %s', (_what, body) => {
      expect(inPom(body)).toEqual(UNUSUAL);
    });

    it('does not matter elsewhere', () => {
      expect(
        inPom(`<build combine.self="override"><plugins><x:y xmlns:x="z"/></plugins></build>
          <dependencies >${dependency()}</dependencies>`)
      ).toEqual([]);
    });
  });

  // The API accepted the file, so what this action cannot follow must not pass as complete
  it.each([
    ['another root element', '<p:project xmlns:p="http://maven.apache.org/POM/4.0.0"/>'],
    [
      'an invisible character in a name',
      '<project><properties><v\uFEFF>1</v\uFEFF></properties></project>',
    ],
    [
      'a letter in a name that is not plain',
      '<project><properties><v\u1680>1</v\u1680></properties></project>',
    ],
    ['an element that is not closed', '<project><modules>'],
    ['a tag it does not know', '<project><!ELEMENT x></project>'],
  ])('reports %s', (_what, content) => {
    expect(findUnreadParts('pom.xml', content)).toEqual([expect.stringContaining('not follow')]);
  });

  // Maven and the API decode the file as declared; this action always reads it as UTF-8
  it.each(['ISO-2022-JP', 'UTF-7', 'UTF-16', 'Shift_JIS', 'IBM037'])(
    'reports a file in the encoding %s, however far away it is declared',
    encoding => {
      const declared = `<?xml version="1.0"${' '.repeat(300)}encoding='${encoding}'?><project/>`;
      expect(findUnreadParts('pom.xml', declared)).toEqual([expect.stringContaining('not follow')]);
    }
  );

  it.each(['UTF-8', 'utf-8', 'ISO-8859-1', 'us-ascii', 'windows-1252', 'Cp1252'])(
    'follows a file in the encoding %s',
    encoding => {
      const declared = `<?xml version="1.0" encoding="${encoding}"?><project/>`;
      expect(findUnreadParts('pom.xml', declared)).toEqual([]);
    }
  );

  it('reports a file in which it sees no project', () => {
    expect(findUnreadParts('pom.xml', 'text')).toEqual([expect.stringContaining('not follow')]);
  });

  // Maven and the API read the two bytes of this name as the two letters of the reference
  it('reports a version from a name that reads differently in the declared encoding', () => {
    const pom = `<?xml version="1.0" encoding="windows-1252"?><project>
      <properties><\u00ca>2.17.1</\u00ca></properties>
      <dependencies>${dependency('${&#xC3;&#x160;}')}</dependencies>
      <profiles><profile><properties><\u00ca>2.14.1</\u00ca></properties></profile></profiles>
    </project>`;
    expect(findUnreadParts('pom.xml', pom)).toEqual([expect.stringContaining('not follow')]);
  });

  it('follows a name with letters of other languages', () => {
    expect(inPom('<properties><ann\u00e9e>1</ann\u00e9e></properties>')).toEqual([]);
  });

  it('follows a file with a byte order mark and a line break at the end', () => {
    expect(findUnreadParts('pom.xml', `\uFEFF${pom('')}\r\n`)).toEqual([]);
  });

  it.each([
    ['a comment', '<!-- <modules><module>a</module></modules> -->'],
    ['a CDATA section', '<name><![CDATA[<modules><module>a</module></modules>]]></name>'],
    ['a processing instruction', '<?x <modules><module>a</module></modules>?>'],
    [
      'plugin configuration',
      '<build><plugins><plugin><configuration><modules><module>a</module></modules></configuration></plugin></plugins></build>',
    ],
    ['an empty list', '<modules/><profiles><profile><dependencies/></profile></profiles>'],
  ])('ignores what looks like a module in %s', (_where, body) => {
    expect(inPom(body)).toEqual([]);
  });

  it.each([
    ['a comment that hides the start of a CDATA section', '<!-- <![CDATA[ -->', '<!-- ]]> -->'],
    ['a CDATA section that hides the start of a comment', '<name><![CDATA[<!--]]></name>', ''],
    ['an attribute with a > in it', '<name a=">" b=\'/>\'>x</name>', ''],
    ['an element that closes itself', '<name/><url />', ''],
  ])('still finds a module after %s', (_what, before, after) => {
    expect(inPom(`${before}<modules><module>a</module></modules>${after}`)).toHaveLength(1);
  });

  it('takes little time on the largest file that is accepted', () => {
    const many = pom(`<dependencies>${dependency().repeat(5000)}</dependencies>`);
    const broken = `<project>${'<a "'.repeat(125000)}`;
    const references = pom(`<dependencies><x>${'${'.repeat(250000)}</x></dependencies>`);
    const started = Date.now();
    findUnreadParts('pom.xml', many);
    findUnreadParts('pom.xml', broken);
    findUnreadParts('pom.xml', references);
    expect(Date.now() - started).toBeLessThan(2000);
  });
});

describe('CycloneDX', () => {
  const component = (name: string, components?: unknown[]) => ({
    name,
    purl: `pkg:npm/${name}@1.0.0`,
    ...(components && { components }),
  });
  const inBom = (components: unknown, name = 'bom.json') =>
    findUnreadParts(name, JSON.stringify({ bomFormat: 'CycloneDX', components }));

  it('is read in full when no component holds others', () => {
    expect(inBom([component('a'), component('b', [])])).toEqual([]);
  });

  it.each(['bom.json', 'out/BOM.json', 'app.CDX.json'])('counts nested components in %s', name => {
    const nested = component('a', [component('b', [component('c')])]);
    expect(inBom([nested], name)).toEqual(['2 components nested inside other components']);
  });

  it('does not count a nested component that is also at the top level', () => {
    expect(inBom([component('a', [component('b')]), component('b')])).toEqual([]);
    const qualified = { name: 'b', purl: 'pkg:npm/b@1.0.0?type=jar' };
    expect(inBom([component('a', [component('b')]), qualified])).toEqual([]);
  });

  it('counts it when the top level has another version, which the version field decides', () => {
    const nested = component('a', [component('b')]);
    expect(inBom([nested, { ...component('b'), version: '2.0.0' }])).toHaveLength(1);
  });

  // The API could not check these at the top level either
  it.each([
    [{ name: 'index.js' }],
    [{ name: 'x', purl: 'pkg:generic/x@1' }],
    [{ name: 'x', version: '1', purl: 'pkg:npm/x' }],
    [{ name: 'x', version: '1', purl: 'pkg:npm/@acme/x' }],
    [{ name: 'x', purl: 'pkg:npm/x@' }],
  ])('does not count the nested component %j, but looks inside it', nested => {
    expect(inBom([component('a', [nested])])).toEqual([]);
    expect(inBom([component('a', [{ ...nested, components: [component('b')] }])])).toHaveLength(1);
  });

  it.each([
    [{ purl: 'pkg:NPM/@acme/x@1' }],
    [{ name: '\u00A0', purl: 'pkg:maven/g/x@1' }],
    [{ name: 'x', purl: 'pkg:npm/x@1\n' }],
  ])('counts the nested component %j', nested => {
    expect(inBom([component('a', [nested])])).toHaveLength(1);
  });

  it.each([
    ['no name', { name: ' ' }],
    ['an invisible name', { name: '\0' }],
    ['no version in its purl', { purl: 'pkg:npm/b' }],
    ['PKG in its purl', { purl: 'PKG:npm/b@1.0.0' }],
  ])('counts it when the API skips the top-level one, which has %s', (_what, change) => {
    const nested = component('a', [component('b')]);
    expect(inBom([nested, { ...component('b'), ...change }])).toHaveLength(1);
  });

  it('counts components in a list written as an object, but not the parts of the project', () => {
    expect(inBom({ x: component('a', [component('b')]) })).toHaveLength(1);
    const inMetadata = (module: unknown) =>
      findUnreadParts(
        'bom.json',
        JSON.stringify({ metadata: { component: component('app', [module]) }, components: [] })
      );
    expect(inMetadata(component('module'))).toEqual([]);
    expect(inMetadata(component('module', [component('b')]))).toHaveLength(1);
  });

  // The API removes these before it reads the file, but JSON.parse does not accept them
  it.each(['\uFEFF', '\u00A0', '\u200B', '\f', '\0'])('reads a file with %j around it', extra => {
    const nested = JSON.stringify({ components: [component('a', [component('b')])] });
    expect(findUnreadParts('bom.json', extra + nested + extra)).toEqual([
      '1 component nested inside another component',
    ]);
  });

  it.each([[null], ['x'], [[null, 1, 'x', { components: 'x' }]]])(
    'does not fail on odd components %j',
    components => {
      expect(inBom(components)).toEqual([]);
    }
  );

  it.each(['{', 'null', '', '{"components":[}'])('reports %j, which it cannot follow', content => {
    expect(findUnreadParts('bom.json', content)).toEqual([expect.stringContaining('not follow')]);
  });

  it('does not run out of stack on deep nesting', () => {
    let n = 0;
    const deep = `{"name":"a","purl":"pkg:npm/a@1","version":"1","components":[`.repeat(2000);
    expect(findUnreadParts('bom.json', deep + ']}'.repeat(2000))).toEqual([]);
    const other = deep.replace(/"version":"1"/g, () => `"version":"${n++}"`);
    expect(findUnreadParts('bom.json', other + ']}'.repeat(2000))).toEqual([
      '1998 components nested inside other components',
    ]);
  });
});

it('takes little time on a long purl', () => {
  const purl = `pkg:npm/${'a@'.repeat(250000)}\n`;
  const started = Date.now();
  findUnreadParts('bom.json', JSON.stringify({ components: [{ components: [{ purl }] }] }));
  expect(Date.now() - started).toBeLessThan(1000);
});

it('does not look into other files', () => {
  expect(findUnreadParts('package.json', '{"components":[{"components":[{}]}]}')).toEqual([]);
  expect(findUnreadParts('app.spdx.json', '{"components":[{"components":[{}]}]}')).toEqual([]);
});
