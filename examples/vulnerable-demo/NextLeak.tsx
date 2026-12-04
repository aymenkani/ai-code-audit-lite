// Intentional vulnerable Next.js demo file
export const clientConfig = {
  serviceKey: process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY,
  stripeSecret: process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY,
};

export function RenderAiAnswer({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
