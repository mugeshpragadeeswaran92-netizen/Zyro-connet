/** @type {import('next').NextConfig} */
const nextConfig = {
  transpilePackages: ['@zyro/shared'],
  images: { unoptimized: true },
};

module.exports = nextConfig;
