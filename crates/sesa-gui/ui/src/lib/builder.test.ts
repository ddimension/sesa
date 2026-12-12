import { describe, expect, it } from 'vitest';
import { addEmptyRow, addField, assign, emptyBuilder, fromEntries, isValid, previewMap, problems, removeRow, rename, suggestName, toEntries, validName } from './builder';

const suggested = [
  { target: 'GH_USER', selector: 'username' },
  { target: 'GH_PASSWORD', selector: 'password' },
];

describe('mapping builder', () => {
  it('click adds a row with the suggested target name', () => {
    let b = addField(emptyBuilder(), 'username', suggested);
    b = addField(b, 'password', suggested);
    expect(toEntries(b)).toEqual(suggested);
    expect(previewMap(b)).toBe('GH_USER=username, GH_PASSWORD=password');
    // Clicking again does not duplicate the field.
    expect(addField(b, 'username', suggested).rows).toHaveLength(2);
    expect(isValid(b)).toBe(true);
  });

  it('falls back to a slug and keeps names unique', () => {
    let b = addField(emptyBuilder(), 'field:api-key', []);
    expect(b.rows[0].name).toBe('FIELD_API_KEY');
    b = addEmptyRow(b, 'GH_USER');
    expect(suggestName(b, 'username', suggested)).toBe('GH_USER_2');
    expect(suggestName(emptyBuilder(), 'uri[1]', [])).toBe('URI_1_');
  });

  it('drops a field onto an empty row, moving it from its old row', () => {
    let b = addField(emptyBuilder(), 'username', suggested);
    b = addEmptyRow(b);
    const empty = b.rows[1].id;
    b = assign(b, empty, 'username', suggested);
    expect(b.rows[0].selector).toBeNull();
    expect(b.rows[1]).toMatchObject({ selector: 'username', name: 'GH_USER' });
    expect(problems(b).get(b.rows[0].id)).toMatch(/Drop a field/);
  });

  it('keeps a user-chosen name on assign but replaces a suggestion', () => {
    let b = addField(emptyBuilder(), 'username', suggested);
    b = assign(b, b.rows[0].id, 'password', suggested);
    expect(b.rows[0].name).toBe('GH_PASSWORD');
    b = rename(b, b.rows[0].id, 'MY_PW');
    b = assign(b, b.rows[0].id, 'username', suggested);
    expect(b.rows[0]).toMatchObject({ name: 'MY_PW', selector: 'username' });
  });

  it('validates target names', () => {
    expect(validName('A_1')).toBe(true);
    expect(validName('1A')).toBe(false);
    expect(validName('A-B')).toBe(false);
    expect(validName('')).toBe(false);
    let b = fromEntries([
      { target: 'A', selector: 'username' },
      { target: 'A', selector: 'password' },
    ]);
    expect(problems(b).get(b.rows[1].id)).toMatch(/already used/);
    expect(isValid(b)).toBe(false);
    b = rename(b, b.rows[1].id, '9x');
    expect(problems(b).get(b.rows[1].id)).toMatch(/letters, digits/);
    b = rename(b, b.rows[1].id, 'B');
    expect(isValid(b)).toBe(true);
    expect(isValid(removeRow(removeRow(b, b.rows[0].id), b.rows[1].id))).toBe(false);
  });
});
