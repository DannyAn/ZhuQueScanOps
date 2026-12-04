export function ZhuqueMark({ className = 'w-7 h-7' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
    >
      <rect width="32" height="32" rx="6" fill="#182235" />
      <rect x="0.5" y="0.5" width="31" height="31" rx="5.5" stroke="#2D3B55" />
      <path
        d="M16 5.5L25.5 11.5L21.2 13.8L16 10.6L10.8 13.8L6.5 11.5L16 5.5Z"
        fill="#C9372C"
      />
      <path
        d="M7.5 14.5L16 19.5L24.5 14.5L22.6 18.8L16 22.8L9.4 18.8L7.5 14.5Z"
        fill="#E05246"
      />
      <path
        d="M12.8 22L16 26.5L19.2 22L16 23.8L12.8 22Z"
        fill="#F1F5F9"
      />
    </svg>
  );
}
