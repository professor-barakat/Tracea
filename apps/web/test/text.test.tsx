import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Safe, hasBidi, plain } from '../src/text';

const RLO_NAME = 'C:\\ProgramData\\victim\\\u202Ecod.3aka3.scr';

describe('bidi-safe text', () => {
  it('detects and names hidden direction characters', () => {
    expect(hasBidi(RLO_NAME)).toBe(true);
    expect(hasBidi('plain.exe')).toBe(false);
    expect(plain(RLO_NAME)).toBe('C:\\ProgramData\\victim\\[RLO]cod.3aka3.scr');
    expect(plain('a\u2066b\u2069')).toBe('a[LRI]b[PDI]');
  });
  it('renders the control as a visible tag, never as the raw character', () => {
    const { container } = render(<Safe text={RLO_NAME} />);
    expect(container.textContent).not.toContain('\u202E');
    expect(container.querySelector('.bidi-tag')?.textContent).toBe('RLO');
    expect(container.querySelector('bdi')?.getAttribute('title')).toMatch(/text-direction/);
  });
  it('leaves ordinary text alone', () => {
    const { container } = render(<Safe text="powershell.exe" />);
    expect(container.textContent).toBe('powershell.exe');
    expect(container.querySelector('.bidi-tag')).toBeNull();
  });
});
