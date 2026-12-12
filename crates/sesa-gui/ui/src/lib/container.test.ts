import { describe, expect, it } from 'vitest';
import { bindingText, combineBindings, containerOptions, defaultOption, emptyBinding, imageWithoutTag } from './container';
import { buildChanges, containerBinding, formFromGrant } from './grantEdit';
import type { ContainerInfo, Grant } from './types';

const c: ContainerInfo = {
  id: '0123456789ab',
  runtime: 'docker',
  inspected: true,
  image: 'registry.example.invalid:5000/acme/web:1.2',
  compose_project: 'shop',
  compose_service: 'web',
};

describe('container options', () => {
  it('strips tags and digests but keeps a registry port', () => {
    expect(imageWithoutTag('registry.example.invalid:5000/acme/web:1.2')).toBe('registry.example.invalid:5000/acme/web');
    expect(imageWithoutTag('ghcr.io/x/y@sha256:abcd')).toBe('ghcr.io/x/y');
    expect(imageWithoutTag('alpine')).toBe('alpine');
  });
  it('prefers the compose service and combines checked options', () => {
    const o = containerOptions(c);
    expect(o.map((x) => x.key)).toEqual(['compose', 'image']);
    expect(defaultOption(o)?.key).toBe('compose');
    expect(combineBindings(o, new Set(['compose', 'image']))).toEqual({
      compose_project: 'shop',
      compose_service: 'web',
      image: 'registry.example.invalid:5000/acme/web',
    });
    expect(combineBindings(o, new Set())).toBeUndefined();
  });
  it('offers nothing without details or for a reported container', () => {
    expect(containerOptions({ id: 'x', runtime: 'unknown', inspected: false })).toEqual([]);
    expect(containerOptions({ ...c, reported: true })).toEqual([]);
  });
  it('describes bindings', () => {
    expect(bindingText({ compose_project: 'shop', compose_service: 'web', image: 'a/b' })).toBe('compose shop/web, image a/b');
    expect(emptyBinding({ image: ' ' })).toBe(true);
  });
});

describe('container binding in the grant form', () => {
  const g: Grant = {
    id: 'g1', agent_id: 'a', item: { item_ref: 'vw://h/a/personal/x', display_name: 'X' }, mapping: 'A=username', reason: 'r',
    granted_at: '2026-01-01T00:00:00Z', granted_by: 'gui', expires_at: null, once: false, uses: 0, last_access_at: null,
    bindings: { cwd_prefix: null, anchor_exe: null, host: null, container: { image: 'a/b', image_id: 'sha256:aa' } },
    status: 'active', output_mode: 'masked', command_pattern: null,
  };
  it('is untouched by default and keeps the image id', () => {
    expect(buildChanges(g, formFromGrant(g))).toEqual({});
    expect(containerBinding(formFromGrant(g))?.image_id).toBe('sha256:aa');
  });
  it('sends null when cleared and a binding when changed', () => {
    const f = formFromGrant(g);
    expect(buildChanges(g, { ...f, ctImage: '', ctImageId: '' }).container).toBeNull();
    expect(buildChanges(g, { ...f, ctService: 'web' }).container).toMatchObject({ image: 'a/b', compose_service: 'web' });
  });
});
