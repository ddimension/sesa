import { describe, expect, it } from 'vitest';
import { formatSize } from './format';
import { diffInfo, attachmentInfo } from './inbox';
import { attachmentName, attachmentSuffix, autoTarget, isAttachmentSelector } from './mapping';
import { fieldName, fieldType, groupFields, pickableFields } from './tree';
import type { FieldDescriptor, InboxEntry, ListedItem } from './types';

const att = (name: string, size?: number): FieldDescriptor => ({ selector: `attachment:${name}`, label: `Attachment: ${name}`, secret: true, size });
const txt = (selector: string): FieldDescriptor => ({ selector, label: selector, secret: false });

describe('formatSize', () => {
  it('formats bytes and binary units', () => {
    expect(formatSize(0)).toBe('0 B');
    expect(formatSize(512)).toBe('512 B');
    expect(formatSize(1229)).toBe('1.2 KiB');
    expect(formatSize(3482)).toBe('3.4 KiB');
    expect(formatSize(20 * 1024)).toBe('20 KiB');
    expect(formatSize(5 * 1024 * 1024)).toBe('5.0 MiB');
    expect(formatSize(-1)).toBe('?');
  });
});

describe('attachment target suggestions (mirror of the core function)', () => {
  it('maps conventional names', () => {
    expect(attachmentSuffix('client.pem')).toBe('CLIENT_CERT_FILE');
    expect(attachmentSuffix('tls.key')).toBe('TLS_KEY_FILE');
    expect(attachmentSuffix('keystore.p12')).toBe('KEYSTORE_PKCS12_FILE');
    expect(attachmentSuffix('kubeconfig')).toBe('KUBECONFIG');
    expect(attachmentSuffix('kubeconfig.yaml')).toBe('KUBECONFIG');
    expect(attachmentSuffix('cert.pem')).toBe('CERT_FILE');
    expect(attachmentSuffix('id_ed25519')).toBe('ID_ED25519_SSH_KEY_FILE');
    expect(attachmentSuffix('notes.txt')).toBe('NOTES_FILE');
    expect(attachmentSuffix('server-key.pem')).toBe('SERVER_KEY_KEY_FILE');
  });
  it('autoTarget uses the item prefix', () => {
    expect(autoTarget('prod db', 'attachment:client.pem')).toBe('PROD_DB_CLIENT_CERT_FILE');
    expect(autoTarget('x', 'attachment:"my file.p12"')).toBe('X_MY_FILE_PKCS12_FILE');
  });
  it('parses selectors', () => {
    expect(isAttachmentSelector('attachment:a.pem')).toBe(true);
    expect(isAttachmentSelector('field:attachment')).toBe(false);
    expect(attachmentName('attachment:"my file.pem"')).toBe('my file.pem');
    expect(attachmentName('password')).toBeNull();
  });
});

describe('attachments in the field picker data', () => {
  const fields = [att('client.pem', 1229), txt('username'), att('big.bin', 3 * 1024 * 1024), txt('password'), txt('*')];
  it('groups regular fields before attachments', () => {
    const g = groupFields(fields);
    expect(g.fields.map((f) => f.selector)).toEqual(['username', 'password', '*']);
    expect(g.attachments.map((f) => f.selector)).toEqual(['attachment:client.pem', 'attachment:big.bin']);
    expect(pickableFields(fields).map((f) => f.selector)).toEqual(['username', 'password', 'attachment:client.pem', 'attachment:big.bin']);
  });
  it('shows the file name and size, never content', () => {
    expect(fieldName('login', att('client.pem', 1229))).toBe('client.pem');
    expect(fieldType(att('client.pem', 1229))).toBe('attachment, 1.2 KiB');
    expect(fieldType(att('x'))).toBe('attachment');
  });
});

describe('attachments in the inbox', () => {
  const entry = (selector: string, size?: number): InboxEntry =>
    ({ secret: { secret_id: 's', selector }, kind: 'existing', agent_name: 'a', target_field: selector, attachment_size: size }) as unknown as InboxEntry;
  it('shows the size of staged attachments', () => {
    expect(attachmentInfo(entry('attachment:a.pem', 1229))).toBe('attachment, 1.2 KiB');
    expect(attachmentInfo(entry('password'))).toBeNull();
  });
  it('words the diff for attachments', () => {
    const item = { account: 'a', item: { fields: [att('a.pem', 1)] } } as unknown as ListedItem;
    expect(diffInfo(entry('attachment:a.pem'), item).kind).toBe('replace');
    expect(diffInfo(entry('attachment:b.pem'), item)).toMatchObject({ kind: 'add', text: 'adds attachment `b.pem`' });
  });
});
