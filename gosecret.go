/*
MIT License

Copyright (c) 2026 gounix

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package gosecret

import (
        "context"
	"strings"
        "encoding/json"
        "maps"
	"errors"
        metaV1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"github.com/gounix/gok8s"
	"log/slog"
)

type RegCredT struct {
	User string
	Passwd string
}

func getSecretValue(namespace string, name string, key string) ([]byte, error) {

        slog.Info("secret.getSecretValue", "namespace", namespace, "name", name, "key", key)
	secretsClient := gok8s.GetClientSet().CoreV1().Secrets(namespace)

        secret, err := secretsClient.Get(context.TODO(), name, metaV1.GetOptions{})
        if err != nil {
                slog.Error("secret.getSecretValue", "secretsClient.Get", err)
		return []byte{}, err
        }

	slog.Info("secret.getSecretValue", "type", secret.Type)
	val, ok := secret.Data[key]
	if ! ok {
		slog.Error("secret.getSecretValuekey not found in secret")
		return []byte{}, errors.New("key not found")
	}
        return val, nil
}

func getCredentialsFromSecret(namespace string, name string) (RegCredT, error) {
	var dat map[string]interface{}
	var regcred RegCredT

	value, err := getSecretValue(namespace, name, ".dockerconfigjson")
        if err != nil {
                slog.Error("secret.GetCredentialsFromSecret", "getSecretValue", err)
		return RegCredT{}, err
        }

        err = json.Unmarshal(value, &dat)
        if err != nil {
                slog.Error("secret.GetCredentialsFromSecret", "json.Unmarshal", err)
		return RegCredT{}, err
        }

        // the auths key
        for auths := range maps.Keys(dat) {
                //fmt.Printf("auths key %s \n", k)
                newdat := dat[auths].(map[string]interface{})
                // the docker-server key
                for k2 := range maps.Keys(newdat) {
                        slog.Info("secret.GetCredentialsFromSecret found registry credentials", "registry", k2)
                        server := newdat[k2].(map[string]interface{})
			regcred.User = server["username"].(string)
			regcred.Passwd = server["password"].(string)
			return regcred, nil
                }
        }
	return RegCredT{}, errors.New("not found")
}

func GetCredentials(authenticated bool, defaultNamespace string, secretname string) (RegCredT, error) {
        var (
		namespace, object string
		regcred RegCredT
		err error
	)

        if authenticated {
                slice := strings.Split(secretname,"/")
                switch len(slice) {
                case 1:
                        namespace, object = defaultNamespace, slice[0]
                case 2:
                        namespace, object = slice[0], slice[1]
                default:
                        slog.Error("secret.getCredentials", "malformed secretname", secretname)
                        return RegCredT{}, errors.New("malformed secretname") 
                }
                regcred, err = getCredentialsFromSecret(namespace, object)
        }
        return regcred, err
}

func GetSshKeyFromSecret(defaultNamespace string, secretname string, key string) ([]byte, error) {
        var namespace, name string

        slice := strings.Split(secretname,"/")
        switch len(slice) {
        case 1:
                namespace, name = defaultNamespace, slice[0]
        case 2:
                namespace, name = slice[0], slice[1]
        default:
                slog.Error("secret.GetSshKeyFromSecret", "malformed secretname", secretname)
                return []byte{}, errors.New("malformed secretname")
        }
        value, err := getSecretValue(namespace, name, key)
        if err != nil {
                slog.Error("secret.GetSshKeyFromSecret", "err", err)
        } else {
                slog.Info("secret.GetSshKeyFromSecret", "ssh-key truncated", value[:10])
        }
        return value, err
}

