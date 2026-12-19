import {
  AppWindow,
  Building2,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronsUpDown,
  CircleAlert,
  Copy,
  Database,
  Ellipsis,
  ExternalLink,
  Eye,
  FolderSync,
  Info,
  Key,
  KeyRound,
  Layers,
  LayoutDashboard,
  Link2,
  Loader2,
  Lock,
  LogOut,
  Menu,
  Pencil,
  Plus,
  ScrollText,
  Search,
  Send,
  Shield,
  SlidersHorizontal,
  ToggleRight,
  TriangleAlert,
  Users,
  Webhook,
  X,
  type LucideIcon,
} from "lucide-react";
import { cn } from "@/lib/utils";

// The console's icons, by name, from lucide: one stroke (2) and one default size (16px).
// Decorative (aria-hidden): the text beside an icon, or the button's aria-label, says what
// it means. The brand mark is BrandMark (basics.tsx), not an icon.

const icons = {
  dashboard: LayoutDashboard,
  users: Users,
  groups: Layers,
  organizations: Building2,
  grants: KeyRound,
  clients: AppWindow,
  resources: Database,
  roles: Shield,
  saml: Link2,
  directories: FolderSync,
  webhooks: Webhook,
  audit: ScrollText,
  settings: SlidersHorizontal,
  features: ToggleRight,
  search: Search,
  menu: Menu,
  close: X,
  chevronDown: ChevronDown,
  chevronRight: ChevronRight,
  updown: ChevronsUpDown,
  check: Check,
  warning: TriangleAlert,
  alert: CircleAlert,
  lock: Lock,
  key: Key,
  eye: Eye,
  signOut: LogOut,
  copy: Copy,
  plus: Plus,
  info: Info,
  external: ExternalLink,
  more: Ellipsis,
  send: Send,
  spinner: Loader2,
  edit: Pencil,
} satisfies Record<string, LucideIcon>;

export type IconName = keyof typeof icons;

/** An icon by name (see the list above); size in px, 16 by default. */
export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  const Svg = icons[name];
  return <Svg className={cn("gh-admin-icon shrink-0", className)} size={size} strokeWidth={2} aria-hidden="true" focusable="false" />;
}
