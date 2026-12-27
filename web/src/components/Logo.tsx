import { cn } from '@/lib/utils'

export function Logo({ size = 40, className }: { size?: number; className?: string }) {
  return (
    <img
      src={size > 192 ? '/logo-512.png' : '/logo-192.png'}
      width={size}
      height={size}
      alt="PrivacyVault"
      className={cn('drop-shadow-[0_0_12px_oklch(0.87_0.27_142/0.45)] select-none', className)}
      draggable={false}
    />
  )
}
