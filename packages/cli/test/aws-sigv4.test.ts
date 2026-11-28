import assert from 'node:assert/strict';
import test from 'node:test';
import { bytesToHex } from '../../core/src/index.ts';
import {
  buildCanonicalQueryString,
  buildCanonicalUri,
  deriveAwsSigV4SigningKey,
  encodeRfc3986,
  signAwsSigV4Request,
} from '../src/providers/aws-sigv4.ts';

test('AWS SigV4 matches official IAM ListUsers documentation test vector', async () => {
  // Official AWS Signature Version 4 documentation example:
  // https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
  const result = await signAwsSigV4Request({
    method: 'GET',
    url: 'https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08',
    region: 'us-east-1',
    service: 'iam',
    credentials: {
      accessKeyId: 'AKIDEXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
    },
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
    },
    date: new Date('2015-08-30T12:36:00.000Z'),
  });

  const expectedCanonicalRequest = [
    'GET',
    '/',
    'Action=ListUsers&Version=2010-05-08',
    'content-type:application/x-www-form-urlencoded; charset=utf-8',
    'host:iam.amazonaws.com',
    'x-amz-date:20150830T123600Z',
    '',
    'content-type;host;x-amz-date',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  ].join('\n');

  assert.equal(result.canonicalRequest, expectedCanonicalRequest);
  assert.equal(
    result.signature,
    '5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7',
  );
  assert.equal(
    result.authorization,
    'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7',
  );

  // Secret access key MUST NEVER appear in signed headers or authorization string
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes('wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY'), false);
});

test('AWS SigV4 signing key derivation matches official vector', async () => {
  const key = await deriveAwsSigV4SigningKey(
    'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
    '20150830',
    'us-east-1',
    'iam',
  );
  assert.equal(
    bytesToHex(key),
    'c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9',
  );
});

test('AWS SigV4 sorts query parameters, encodes RFC 3986, and includes session token', async () => {
  assert.equal(encodeRfc3986("a b!*'()~_-."), 'a%20b%21%2A%27%28%29~_-.');
  assert.equal(buildCanonicalUri('/v1/foo/../bar/baz'), '/v1/bar/baz');
  assert.equal(
    buildCanonicalQueryString(new URLSearchParams('z=2&a=hello world&a=1')),
    'a=1&a=hello%20world&z=2',
  );

  const signed = await signAwsSigV4Request({
    method: 'POST',
    url: 'https://iam.amazonaws.com/?Version=2010-05-08&Action=ListRoles',
    region: 'us-east-1',
    service: 'iam',
    credentials: {
      accessKeyId: 'ASIAEXAMPLE123456789',
      secretAccessKey: 'super-secret-signing-material-0000000000',
      sessionToken: 'FwoGZXIvYXdzEBYaDExampleSessionToken',
    },
    body: 'Action=ListRoles',
    date: new Date('2026-11-27T16:00:00.000Z'),
  });

  assert.equal(signed.signedHeaders, 'host;x-amz-date;x-amz-security-token');
  assert.equal(signed.headers['x-amz-security-token'], 'FwoGZXIvYXdzEBYaDExampleSessionToken');
  assert.equal(signed.signature.length, 64);
  assert.match(signed.signature, /^[0-9a-f]{64}$/);
});

test('AWS SigV4 double-encodes non-S3 paths and rejects CRLF/injection in credentials/scope', async () => {
  // Non-S3 (doubleEncodePath=true): space -> %20 -> %2520
  assert.equal(buildCanonicalUri('/documents and settings/a%20b', true), '/documents%2520and%2520settings/a%2520b');
  // S3 (doubleEncodePath=false): single-encode space -> %20
  assert.equal(buildCanonicalUri('/documents and settings/a%20b', false), '/documents%20and%20settings/a%20b');

  // Reject CRLF/comma/whitespace in accessKeyId, region, service, or sessionToken
  await assert.rejects(
    () =>
      signAwsSigV4Request({
        method: 'POST',
        url: 'https://iam.amazonaws.com/',
        region: 'us-east-1',
        service: 'iam',
        credentials: { accessKeyId: 'AKID,evil\r\nX-Injected: 1', secretAccessKey: 'secret' },
      }),
    TypeError,
  );
  await assert.rejects(
    () =>
      signAwsSigV4Request({
        method: 'POST',
        url: 'https://iam.amazonaws.com/',
        region: 'us-east-1\r\n',
        service: 'iam',
        credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'secret' },
      }),
    TypeError,
  );
  await assert.rejects(
    () =>
      signAwsSigV4Request({
        method: 'POST',
        url: 'https://iam.amazonaws.com/',
        region: 'us-east-1',
        service: 'iam',
        credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'secret', sessionToken: 'tok\r\nbad' },
      }),
    TypeError,
  );
});
