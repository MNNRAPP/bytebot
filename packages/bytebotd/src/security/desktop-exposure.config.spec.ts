import * as fs from 'fs';
import * as path from 'path';

/**
 * Shipped defaults that make the unauthenticated desktop API reachable
 * beyond the machine, and that turn a desktop action into host control.
 * These assertions fail until the defaults match the documented
 * localhost-only model.
 */

const repoRoot = path.resolve(__dirname, '../../../..');

const composeFiles = [
  'docker/docker-compose.yml',
  'docker/docker-compose.core.yml',
  'docker/docker-compose.development.yml',
  'docker/docker-compose.proxy.yml',
  'docker/docker-compose-claude-code.yml',
];

function publishedHostMappings(text: string): string[] {
  const mappings: string[] = [];
  let inPorts = false;
  for (const line of text.split('\n')) {
    if (/^\s*ports:\s*$/.test(line)) {
      inPorts = true;
      continue;
    }
    if (!inPorts) {
      continue;
    }
    if (/^\s*-\s+/.test(line)) {
      const match = line.match(/["']([^"']+)["']/);
      if (match && match[1].includes('9990')) {
        mappings.push(match[1]);
      }
      continue;
    }
    if (line.trim() !== '') {
      inPorts = false;
    }
  }
  return mappings;
}

function isLoopbackPublish(mapping: string): boolean {
  const parts = mapping.split(':');
  if (parts.length !== 3) {
    return false;
  }
  return parts[0] === '127.0.0.1' || parts[0] === '::1';
}

describe('shipped desktop exposure', () => {
  it.each(composeFiles)(
    '%s publishes the desktop port only on loopback, or not at all',
    (relativePath) => {
      const text = fs.readFileSync(path.join(repoRoot, relativePath), 'utf8');
      const mappings = publishedHostMappings(text);
      const wide = mappings.filter((mapping) => !isLoopbackPublish(mapping));
      expect(wide).toEqual([]);
    },
  );

  it.each(composeFiles)(
    '%s does not run the desktop container privileged',
    (relativePath) => {
      const text = fs.readFileSync(path.join(repoRoot, relativePath), 'utf8');
      expect(text).not.toMatch(/privileged:\s*true/);
    },
  );

  it('helm desktop chart does not default the container to privileged', () => {
    const values = fs.readFileSync(
      path.join(repoRoot, 'helm/charts/bytebot-desktop/values.yaml'),
      'utf8',
    );
    const deployment = fs.readFileSync(
      path.join(
        repoRoot,
        'helm/charts/bytebot-desktop/templates/deployment.yaml',
      ),
      'utf8',
    );
    expect(values).not.toMatch(/privileged:\s*true/);
    expect(deployment).not.toMatch(/privileged:\s*true/);
  });

  it('desktop image does not grant the desktop user passwordless sudo', () => {
    const dockerfile = fs.readFileSync(
      path.join(repoRoot, 'packages/bytebotd/Dockerfile'),
      'utf8',
    );
    expect(dockerfile).not.toMatch(/NOPASSWD\s*:\s*ALL/);
  });
});
