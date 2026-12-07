'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {maskPii,pseudonymizeUserId,pseudonymizeSessionId,detectPiiFindings}=require('../services/piiMasker');

test('Masks phone and email before analytics persistence',()=>{
  const value=maskPii('Телефон: +7 (701) 123-45-67, адрес email: demo@example.com');
  assert.match(value,/\+7 \*\*\* \*\*\*-\*\*-67/);
  assert.match(value,/\[EMAIL\]/);
  assert.ok(!value.includes('demo@example.com'));
  assert.deepEqual(detectPiiFindings(value),[]);
});

test('Pseudonymization is stable and does not expose raw ID',()=>{
  const a=pseudonymizeUserId('123456789');
  const b=pseudonymizeUserId('123456789');
  assert.equal(a,b);
  assert.match(a,/^usr_[a-f0-9]{12}$/);
  assert.ok(!a.includes('123456789'));
  assert.match(pseudonymizeSessionId('example-session'),/^ses_[a-f0-9]{12}$/);
});

test('Handles name and non-PII text',()=>{
  assert.match(maskPii('Меня зовут Анна'),'[ИМЯ]');
  assert.equal(maskPii('Какие категории номеров?'),'Какие категории номеров?');
});
