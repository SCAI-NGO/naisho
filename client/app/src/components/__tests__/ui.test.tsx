// SPDX-License-Identifier: AGPL-3.0-or-later

import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Field, TextArea } from '../ui';

function expectPrivate(el: HTMLElement) {
  expect(el).toHaveAttribute('autocomplete', 'off');
  expect(el).toHaveAttribute('autocorrect', 'off');
  expect(el).toHaveAttribute('autocapitalize', 'off');
  expect(el).toHaveAttribute('spellcheck', 'false');
  expect(el).toHaveAttribute('data-lpignore', 'true');
}

describe('text fields', () => {
  it('keep keyboards, autofill and password managers out, also for passwords', () => {
    render(
      <>
        <Field label="Password" type="password" autoComplete="current-password" />
        <Field label="Login name" />
        <TextArea label="Code" />
      </>,
    );
    expectPrivate(screen.getByLabelText('Password'));
    expectPrivate(screen.getByLabelText('Login name'));
    expectPrivate(screen.getByLabelText('Code'));
  });
});
