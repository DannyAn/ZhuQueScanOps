/// <reference types="vite/client" />

declare const __APP_VERSION__: string;
declare const __APP_COMMIT__: string;
declare const __BUILD_TIME__: string;

interface ImportMetaEnv {
  readonly VITE_APP_VERSION?: string;
  readonly VITE_GIT_SHA?: string;
  readonly VITE_BUILD_TIME?: string;
  readonly VITE_SUPPORT_OWNER?: string;
  readonly VITE_SUPPORT_EMAIL?: string;
  readonly VITE_SUPPORT_CHANNEL?: string;
  readonly VITE_SUPPORT_NOTICE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
