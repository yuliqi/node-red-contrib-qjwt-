module.exports = function(RED) {
    const jwt = require('jsonwebtoken');
    const jwksClient = require('jwks-rsa');
    const Ajv = require("ajv");
    const addFormats = require("ajv-formats");

    const ajv = new Ajv({
        allErrors: true,
        messages: true,
        $data: true,
        strictTypes: false,
        strictSchema: false
    });
    addFormats(ajv);

    function JwtVerify(config) {
        RED.nodes.createNode(this, config);
        Object.assign(this, config);
        const node = this;

        let currentJwkUrl = null;
        let jwksClientInstance = null;

        async function getJwksClient(jwkurl) {
            if (jwkurl !== currentJwkUrl) {
                currentJwkUrl = jwkurl;
                jwksClientInstance = jwksClient({ jwksUri: jwkurl });
            }
            return jwksClientInstance;
        }

        node.on('input', async function(msg) {
            try {
                const output = node.output || 'payload';
                let token = "";

                if (node.token === 'payload' || node.token === 'token') {
                    token = msg[node.token];
                } else if (node.token === 'bearer_authorization_header' && msg.req?.get("authorization")) {
                    const authz = msg.req.get("authorization").split(" ");
                    token = (authz.length === 2 && authz[0] === 'Bearer') ? authz[1] : null;
                } else if (node.token === 'query_params' && msg.req?.query?.access_token) {
                    token = msg.req.query.access_token;
                }

                if (!token) throw new Error('未找到 JWT token');

                const ignoreExpiration = RED.util.evaluateNodeProperty(node.ignoreExpiration, node.ignoreExpirationType, node);
                const ignoreNotBefore = RED.util.evaluateNodeProperty(node.ignoreNotBefore, node.ignoreNotBeforeType, node);
                let options = { ignoreExpiration, ignoreNotBefore };

                const audience = await evaluateNodeProperty(node.audience, node.audienceType, node, msg);
                if (audience) options.audience = audience;

                const issuer = await evaluateNodeProperty(node.issuer, node.issuerType, node, msg);
                if (issuer) options.issuer = issuer;

                const maxAge = await evaluateNodeProperty(node.maxAge, node.maxAgeType, node, msg);
                if (maxAge) options.maxAge = maxAge;

                if (node.algorithms) options.algorithms = node.algorithms.split(',');

                switch (node.mode) {
                    case 'secret': {
                        const secret = await evaluateNodeProperty(node.secret, node.secretType, node, msg);
                        if (!secret) throw new Error('未找到变量 "Secret"');
                        msg[output] = jwt.verify(token, secret, options);
                        break;
                    }
                    case 'public-key': {
                        const publicKey = await evaluateNodeProperty(node.publicKey, node.publicKeyType, node, msg);
                        if (!publicKey) throw new Error('未找到变量 "Public Key"');
                        msg[output] = jwt.verify(token, publicKey, options);
                        break;
                    }
                    case 'jwtid': {
                        const autoDetectjwkid = await evaluateNodeProperty(node.autoDetectjwkid, node.autoDetectjwkidType, node, msg);
                        let jwkid;
                        if (autoDetectjwkid) {
                            if (!options.algorithms?.length)
                                throw new Error('未指定算法，请在使用自动检测 JWK KID 时指定至少一个算法');
                            const decoded = jwt.decode(token, { complete: true });
                            if (!decoded?.header?.kid)
                                throw new Error('在 JWT 头中未找到 KID');
                            jwkid = decoded.header.kid;
                        } else {
                            jwkid = await evaluateNodeProperty(node.jwkid, node.jwkidType, node, msg);
                            if (!jwkid) throw new Error('未找到变量 "JWK KID"');
                        }
                        const jwkurl = await evaluateNodeProperty(node.jwkurl, node.jwkurlType, node, msg);
                        if (!jwkurl) throw new Error('未找到变量 "JWK URL"');
                        const client = await getJwksClient(jwkurl);
                        const key = await client.getSigningKey(jwkid);
                        const signingKey = key.getPublicKey() || key.rsaPublicKey();
                        if (!autoDetectjwkid) options.algorithms = [key.alg];
                        msg[output] = jwt.verify(token, signingKey, options);
                        break;
                    }
                }

                // ✅ 校验约束（带中文错误提示）
                if (node.constraints && Array.isArray(node.constraints)) {
                    let schema = {
                        type: "object",
                        properties: {},
                        required: [],
                        additionalProperties: true
                    };
                    schema = generateConstraints(node.constraints, schema);
                    const validate = ajv.compile(schema);
                    const valid = validate(msg[output]);
                    if (!valid) {
                        const translated = validate.errors.map(e => translateAjvError(e));
                        msg.payload = translated;
                        node.error(translated.join('；'), msg);
                        return;
                    }
                }

                node.send(msg);
            } catch (error) {
                node.error(error.message, msg);
            }
        });
    }

    RED.nodes.registerType("qjwt-verify", JwtVerify);

    // --- 辅助函数 ---
    function evaluateNodeProperty(value, type, node, msg) {
        return new Promise((resolve, reject) => {
            RED.util.evaluateNodeProperty(value, type, node, msg, (err, result) => {
                if (err) reject(err);
                else resolve(result);
            });
        });
    }

    function generateConstraints(constraints, schema) {
        constraints.forEach(x => {
            const propertyPath = RED.util.normalisePropertyExpression(x.property);
            const propertyName = propertyPath.pop();
            const parentSchema = prepareNestedProperty(propertyPath, schema);
            typeContrain(propertyName, x.validator, x.value, x.typeValue, x.error, parentSchema);
        });
        return schema;
    }

    function prepareNestedProperty(propertyPath, schema) {
        let currentSchema = schema;
        propertyPath.forEach((part) => {
            if (!currentSchema.required.includes(part)) currentSchema.required.push(part);
            if (!currentSchema.properties[part]) {
                currentSchema.properties[part] = {
                    type: 'object',
                    properties: {},
                    required: [],
                    additionalProperties: true
                };
            }
            currentSchema = currentSchema.properties[part];
        });
        return currentSchema;
    }

    function typeContrain(property, validator, value, typeValue, error, schema) {
        if (!schema.properties[property]) schema.properties[property] = {};
        switch (validator) {
            case 'required':
                if (!schema.required.includes(property)) schema.required.push(property);
                break;
            case 'type':
                schema.properties[property].type = value;
                break;
            case 'email':
                schema.properties[property].type = 'string';
                schema.properties[property].format = 'email';
                break;
            case 'pattern':
                schema.properties[property].pattern = value;
                break;
            case 'equal':
                schema.properties[property].const = value;
                break;
            case 'minlength':
                schema.properties[property].type = 'string';
                schema.properties[property].minLength = parseInt(value);
                break;
            case 'maxlength':
                schema.properties[property].type = 'string';
                schema.properties[property].maxLength = parseInt(value);
                break;
        }
    }

    // 🌏 中文错误翻译
    function translateAjvError(e) {
        let field = e.instancePath ? e.instancePath.replace(/^\//, '') : '根对象';
        switch (e.keyword) {
            case 'type': return `字段 ${field} 类型应为 ${e.params.type}`;
            case 'required': return `缺少必要字段 ${e.params.missingProperty}`;
            case 'pattern': return `字段 ${field} 不符合正则规则 ${e.params.pattern}`;
            case 'minLength': return `字段 ${field} 长度不能少于 ${e.params.limit}`;
            case 'maxLength': return `字段 ${field} 长度不能超过 ${e.params.limit}`;
            case 'format': return `字段 ${field} 格式不正确`;
            case 'const': return `字段 ${field} 必须为固定值 ${e.params.allowedValue}`;
            case 'enum': return `字段 ${field} 的值不在允许列表中`;
            default: return `${field} ${e.message}`;
        }
    }
};
