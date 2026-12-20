import keetanetworkConfig from '@keetanetwork/eslint-config-typescript';

/** @type {import('eslint').Linter.Config[]} */
export default [
	{
		ignores: ['**/*', '!tests/**', '!benchmark/**', '!utils/**', 'utils/create-ci-workflow']
	},
	...keetanetworkConfig
];
