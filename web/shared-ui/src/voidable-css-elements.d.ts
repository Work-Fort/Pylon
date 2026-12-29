import type { JSX } from '@solidjs/web';

declare module '@solidjs/web' {
  namespace JSX {
    interface IntrinsicElements {
      'void-brand': JSX.HTMLAttributes<HTMLElement>;
      'void-identity': JSX.HTMLAttributes<HTMLElement> & { size?: 'sm' | 'md' | 'lg' };
      'void-spacer': JSX.HTMLAttributes<HTMLElement>;
      'void-rows': JSX.HTMLAttributes<HTMLElement>;
      'void-row': JSX.HTMLAttributes<HTMLElement>;
      'void-row-text': JSX.HTMLAttributes<HTMLElement>;
    }
  }
}
