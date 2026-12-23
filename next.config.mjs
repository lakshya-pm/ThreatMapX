/** @type {import('next').NextConfig} */
const nextConfig = {
  // Plain files: the Python server hands them out in production, and any static host can show the sample data.
  output: 'export',
  trailingSlash: true,
  images: { unoptimized: true },
};

export default nextConfig;
